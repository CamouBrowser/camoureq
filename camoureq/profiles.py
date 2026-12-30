"""The network fingerprint of each supported browser version.

A clearance cookie is bound to the handshake it was issued to, so every supported version has a file in
`fingerprints/`: the browser's TLS ClientHello and HTTP/2 frames, and its QUIC ClientHello, transport
parameters and HTTP/3 SETTINGS. The transport replays the hellos byte for byte (with fresh keys, randoms
and GREASE, and shuffled where the browser shuffles) and the rest field by field.
`tests/test_fingerprint.py` holds both to the file.

`fingerprints/newest.json` names the version a session of each browser uses on each system: the newest
one that enough real visitors were seen on. scripts/learn_fingerprints.py writes it.
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass
from functools import cache
from importlib import resources
from typing import Any

from ._transport import client
from .errors import UnsupportedBrowser

FINGERPRINTS = resources.files(__package__) / "fingerprints"
NEWEST: dict[str, dict[str, str]] = json.loads((FINGERPRINTS / "newest.json").read_text())


def _numbers(name: str) -> tuple[str, list[int]]:
    browser, version = name.split("-")
    return browser, [int(n) for n in version.split(".")]


# Every browser version with a fingerprint, such as "chrome-159.0.8154.112", oldest first.
BROWSERS = tuple(sorted(
    (f.name.removesuffix(".json") for f in FINGERPRINTS.iterdir() if f.name.endswith(".json") and "-" in f.name),
    key=_numbers,
))
# CaptchaKraken earns its clearances with Firefox, and names it by the version alone.
FIREFOX_VERSIONS = tuple(name.removeprefix("firefox-") for name in BROWSERS if name.startswith("firefox-"))


# The window Firefox opens every HTTP/2 stream to, above the one in its SETTINGS, and the largest DATA
# frame it writes (network.http.http2.pull-allowance and .chunk-size).
STREAM_WINDOW = 12 * 1024 * 1024
DATA_FRAME_SIZE = 16_000
# Chrome's largest DATA frame: 16384 bytes with the frame's 9-byte head.
CHROME_DATA_FRAME_SIZE = 16_375
INITIAL_WINDOW_SIZE = 4  # the SETTINGS identifier (RFC 9113, section 6.5.2)


@dataclass(frozen=True)
class Profile:
    name: str  # one of BROWSERS
    # The capture's navigation headers in wire order, without pseudo-headers. "<cookie>" marks where
    # the cookie goes; those that say who the user is are replaced by the session's identity.
    headers: tuple[tuple[str, str], ...]
    preset: str  # the transport's name for it, registered by profile()

    @property
    def browser(self) -> str:
        return self.name.split("-")[0]

    @property
    def major(self) -> int:
        return _numbers(self.name)[1][0]


def newest(browser: str, os: str) -> str:
    """The version a session of `browser` uses on `os`. A system on which no version has enough visitors
    yet takes the newest of the others: a browser's handshake is the same on every desktop system."""
    versions = NEWEST[browser]
    return versions.get(os) or max(versions.values(), key=_numbers)


def capture(name: str) -> dict[str, Any]:
    """The recorded handshake a profile is built from."""
    if name not in BROWSERS:
        raise UnsupportedBrowser(name, BROWSERS)
    recorded: dict[str, Any] = json.loads((FINGERPRINTS / f"{name}.json").read_text())
    return recorded


_registering = threading.Lock()


def profile(name: str) -> Profile:
    """The profile for a browser version. An unknown one raises: replaying a cookie with another
    version's handshake gets it refused on every request."""
    with _registering:  # the transport takes each preset once, and `cache` alone lets two threads in
        return _register(name)


@cache
def _register(name: str) -> Profile:
    cap = capture(name)
    preset = f"camoureq-{name}"
    build = _chrome_preset if name.startswith("chrome-") else _firefox_preset
    client.load_preset_from_json(json.dumps({"version": 1, "preset": {"name": preset, **build(cap)}}))
    return Profile(
        name=name,
        headers=tuple((k, v) for k, v in cap["http2"]["headers"] if not k.startswith(":")),
        preset=preset,
    )


def _http2(cap: dict[str, Any]) -> dict[str, Any]:
    h2 = cap["http2"]
    settings, window = h2["connection_frames"][0]["settings"], h2["connection_frames"][1]["increment"]
    return {
        "settings": [{"id": i, "value": v} for i, v in settings],
        "settings_order": [i for i, _ in settings],
        "connection_window_update": window,
        "stream_weight": h2["headers_priority"]["weight"],
        "stream_exclusive": h2["headers_priority"]["exclusive"],
        "pseudo_order": [k for k, _ in h2["headers"] if k.startswith(":")],
    }


def _http3(cap: dict[str, Any]) -> dict[str, Any]:
    h3 = cap["http3"]
    return {
        "pseudo_order": [k for k, _ in h3["headers"] if k.startswith(":")],
        "quic_connection_id_length": h3["initial"]["scid_len"],
        "quic_initial_packet_size": h3["initial"]["datagram_sizes"][0],
    }


def _hellos(cap: dict[str, Any]) -> dict[str, Any]:
    return {
        "raw_client_hello": cap["tls"]["raw_client_hello"],
        "raw_quic_client_hello": cap["http3"]["raw_client_hello"],
        # Extensions uTLS has no type for are sent as captured instead of refused.
        "allow_blunt_mimicry": True,
    }


def _chrome_preset(cap: dict[str, Any]) -> dict[str, Any]:
    return {
        # What a capture does not show comes from the transport's own Chrome preset: the priorities of
        # other requests, how the Initial packets are cut up, and the GREASE that is new every time.
        "based_on": "chrome-158-linux",
        "tls": {**_hellos(cap), "permute_raw_hello": True},
        "http2": {
            **_http2(cap),
            "hpack_indexing_policy": "chrome",
            "data_frame_max_size": CHROME_DATA_FRAME_SIZE,
        },
        "http3": _http3(cap),
        "protocols": {"http3": True, "h3_discovery": "alt-svc"},
    }


def _firefox_preset(cap: dict[str, Any]) -> dict[str, Any]:
    settings = cap["http2"]["connection_frames"][0]["settings"]
    return {
        # Firefox's priority table and HTTP/1.1 behaviour come from the transport's own Firefox
        # preset; everything the capture shows is set from it.
        "based_on": "firefox-148-linux",
        "tls": _hellos(cap),
        "http2": {
            **_http2(cap),
            "hpack_indexing_policy": "firefox",
            "first_stream_id": 3,  # Firefox keeps 1 for an upgrade from HTTP/1.1
            "stream_window_update": STREAM_WINDOW - dict(settings)[INITIAL_WINDOW_SIZE],
            "data_frame_max_size": DATA_FRAME_SIZE,
        },
        "http3": {
            **_http3(cap),
            "settings": cap["http3"]["settings"],
            "quic_transport_param_order": "capture",
            "quic_firefox_style_initial": True,
            "quic_hello_permutation": "nss",
            "quic_chrome_style_initial": False,
            "send_grease_frames": False,
        },
        "protocols": {"http3": True, "h3_discovery": "alt-svc"},
    }
