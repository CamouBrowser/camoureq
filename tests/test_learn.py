"""How fingerprints are brought up to what visitors send (scripts/learn_fingerprints.py)."""

import json
import shutil

import pytest

from camoureq.profiles import FINGERPRINTS, NEWEST, capture
from scripts.learn_fingerprints import CONTENT, brands, learn, recorded

CHROME, FIREFOX = NEWEST["chrome"]["windows"], NEWEST["firefox"]["windows"]


@pytest.fixture
def directory(tmp_path):
    for name in (CHROME, FIREFOX):
        shutil.copy(str(FINGERPRINTS / f"{name}.json"), tmp_path)
    newest = {name.split("-")[0]: {"windows": name} for name in (CHROME, FIREFOX)}
    (tmp_path / "newest.json").write_text(json.dumps(newest))
    return tmp_path


def always(value):
    return {"kind": "invariant", "value": value}


def visitors(name, version, os="windows", change=lambda parts: None):
    """fp-netprint's class file for visitors on `version` who send what the fingerprint `name` has, after
    `change` was made to it."""
    parts = recorded(capture(name))
    change(parts)
    out = {"class": {"browser": name.split("-")[0], "version": version, "os": os, "form_factor": "desktop"},
           "window": {"from": "2026-12", "to": "2026-12"}}

    def hello(part):
        order = part.get("extension order")
        lengths = [{"id": e, "length": always(n)} for e, n in part["lengths"].items() if e in part["extensions"]]
        fields = {n: always(part[n]) for n in ("legacy_version", "ciphers", "compression")}
        return fields | {n: always(part[n]) for n, _ in CONTENT.values() if part[n] is not None} | {
            "extensions": {"value": part["extensions"], "lengths": lengths,
                           "order": always(order) if order else {"kind": "per_connection", "permuted": True}}}

    def header_order(section):
        return always(section["pseudo_headers"])

    quic, h2, h3, headers = parts["quic"], parts["http2"], parts["http3"], dict(parts["headers"])
    order = headers.pop("order")
    fields = {
        "tls": hello(parts["tls"]),
        "quic": hello(quic) | {
            "scid_len": always(quic["scid_len"]), "datagram_sizes": always(quic["datagram_sizes"]),
            "transport_params": {"parameters": [
                {"id": i} | ({} if v is None else {"value": always(v)})
                for i, v in quic["transport parameters"].items()]}},
        "http2": {"settings": always(h2["settings"]), "window_update": always(h2["window_update"]),
                  "pseudo_header_order": header_order(h2),
                  "hpack_path": always(h2["compression"][0]), "hpack_tie": always(h2["compression"][1])},
        "http3": {"settings": always(h3["settings"]), "pseudo_header_order": header_order(h3)},
        "navigation": {"header_order": always(order), "header_order_source": always("wire"),
                       "values": always(headers)},
    }
    return out | {part: {"status": "learned", "variants": [{"fields": f}]} for part, f in fields.items()}


def newest_in(directory):
    return json.loads((directory / "newest.json").read_text())


@pytest.mark.parametrize("name", [CHROME, FIREFOX])
def test_a_version_that_sends_the_same_is_added_and_used_on_the_systems_it_was_seen_on(directory, name):
    browser = name.split("-")[0]
    assert learn([visitors(name, "170.0", "macos")], directory) == []
    assert newest_in(directory)[browser] == {"windows": name, "macos": f"{browser}-170.0"}
    old, new = capture(name), json.loads((directory / f"{browser}-170.0.json").read_text())
    assert new["tls"] == old["tls"] and new["http3"]["tls"] == old["http3"]["tls"]
    headers = dict(new["http2"]["headers"])
    assert "/170.0" in headers["user-agent"] and name.split("-")[1].split(".")[0] not in headers["user-agent"]
    if browser == "chrome":
        assert headers["sec-ch-ua"] == brands(170)


@pytest.mark.parametrize("name", [CHROME, FIREFOX])
def test_what_visitors_send_differently_is_taken_over(directory, name):
    def change(parts):
        for part in ("tls", "quic"):
            parts[part]["sig_algs"] = parts[part]["sig_algs"][:-1]
            parts[part]["lengths"][13] -= 2
        parts["tls"]["ciphers"] = parts["tls"]["ciphers"][:-1]
        parts["quic"]["transport parameters"][4] = 1234567
        parts["http2"]["window_update"] = 7654321
        parts["http2"]["settings"] = [[1, 4096], *parts["http2"]["settings"][1:]]
        parts["headers"]["order"] = parts["headers"]["order"][::-1]
        parts["headers"]["accept"] = "text/html"

    browser = name.split("-")[0]
    seen = visitors(name, "170.0", change=change)
    assert learn([seen], directory) == []
    new = json.loads((directory / f"{browser}-170.0.json").read_text())
    old = capture(name)
    assert new["tls"]["ciphers"] == old["tls"]["ciphers"][:-1]
    assert new["http3"]["tls"]["sig_algs"] == old["http3"]["tls"]["sig_algs"][:-1]
    assert [4, 1234567] in new["http3"]["transport_parameters"]
    assert new["http2"]["akamai"].startswith("1:4096;") and "|7654321|" in new["http2"]["akamai"]
    assert dict(new["http3"]["headers"])["accept"] == "text/html"
    # And a second look at the same visitors finds nothing to do.
    assert learn([seen], directory) == []


def test_an_extension_without_known_content_is_reported_and_nothing_is_written(directory):
    def change(parts):
        parts["tls"]["extensions"] = sorted([*parts["tls"]["extensions"], 4242])

    (problem,) = learn([visitors(CHROME, "170.0", change=change)], directory)
    assert "chrome 170.0 on windows" in problem and "extension 4242" in problem
    assert not (directory / "chrome-170.0.json").exists()
    assert newest_in(directory)["chrome"] == {"windows": CHROME}


def test_visitors_who_send_something_else_than_their_version_s_file_are_reported(directory):
    version = CHROME.split("-")[1].split(".")[0] + ".0.0.0"
    (problem,) = learn([visitors(CHROME, version, change=lambda p: p["http2"].update(window_update=1))], directory)
    assert CHROME in problem and '"window_update": 1' in problem


@pytest.mark.parametrize("part", ["tls", "quic", "navigation"])
def test_a_version_too_few_visitors_were_seen_with_is_not_used(directory, part):
    seen = visitors(CHROME, "170.0")
    seen[part] = {"status": "below_threshold"}
    assert learn([seen], directory) == []
    assert not (directory / "chrome-170.0.json").exists()
    assert newest_in(directory)["chrome"] == {"windows": CHROME}


def test_a_header_order_the_web_server_made_is_not_taken(directory):
    seen = visitors(CHROME, "170.0")
    seen["navigation"]["variants"][0]["fields"]["header_order_source"] = always("forwarded")
    assert learn([seen], directory) == []
    assert not (directory / "chrome-170.0.json").exists()


def test_an_older_version_does_not_replace_a_newer_one(directory):
    assert learn([visitors(CHROME, "150.0.0.0")], directory) == []
    assert newest_in(directory)["chrome"] == {"windows": CHROME}


@pytest.mark.parametrize(("major", "sent"), [
    (159, '"Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159"'),
])
def test_chrome_s_brands_are_computed_as_chromium_does(major, sent):
    assert brands(major) == sent
    assert dict(capture(CHROME)["http2"]["headers"])["sec-ch-ua"] == brands(int(CHROME[7:10]))
