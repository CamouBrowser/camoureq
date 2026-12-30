"""Takes the newest browser versions from what real visitors sent.

    python scripts/learn_fingerprints.py netprint.tar

fp-process writes, every week, what each browser version sends when it connects, for every version that at
least 5 devices on 2 networks were seen with (`fp-netprint`, attached to its releases as netprint.tar).
This reads that and

  * for a version newer than the ones in camoureq/fingerprints/ writes a fingerprint: the newest recording of
    that browser with everything in it that visitors now send differently;
  * for a version that is there already checks that it is still what visitors send;
  * writes camoureq/fingerprints/newest.json, the version a session uses on each system.

No browser is opened. What the visitors' data cannot explain, such as an extension nobody has the content of,
is an error that names it: then record that version once with scripts/capture_browsers.py.
"""

from __future__ import annotations

import argparse
import base64
import copy
import json
import os
import struct
import sys
import tarfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

from quiccatcher import hello_record, varint  # noqa: E402
from tlscatcher import GREASE, parse_client_hello  # noqa: E402

from scripts.capture_browsers import FINGERPRINTS, numbers, shuffled, tls_record  # noqa: E402

BROWSERS = ("chrome", "firefox")
PARTS = ("tls", "http2", "http3", "quic", "navigation")
SERVER_NAME, ALPN, KEY_SHARE, TRANSPORT_PARAMETERS = 0, 16, 51, 57
A_GREASE = min(GREASE)
# How each browser compresses headers, which the transport does by rule: fpcollect's names for how a path is
# written and for a value that Huffman coding does not shorten.
COMPRESSION = {"chrome": ("w4", "raw"), "firefox": ("w5", "huffman")}
# The headers whose place or value belongs to the request and not to the browser.
OF_THE_REQUEST = {"cookie", "sec-fetch-user", "alt-used", "te"}
CONSTANT_HEADERS = ("accept", "accept-encoding", "upgrade-insecure-requests")


class Unexplained(Exception):
    """Visitors send something that no recording of the browser has."""


# ---- a ClientHello ------------------------------------------------------------------------------

def u16s(values: list[int]) -> bytes:
    return b"".join(struct.pack(">H", v) for v in values)


def sized(body: bytes, form: str = ">H") -> bytes:
    return struct.pack(form, len(body)) + body


def names(values: list[str]) -> bytes:
    return sized(b"".join(sized(v.encode(), ">B") for v in values))


# The content of each extension that is a list the visitors' data has in full, by the data's name for it.
CONTENT: dict[int, tuple[str, Callable[[Any], bytes]]] = {
    10: ("groups", lambda v: sized(u16s(v))),
    11: ("point_formats", lambda v: sized(bytes(v), ">B")),
    13: ("sig_algs", lambda v: sized(u16s(v))),
    ALPN: ("alpn", names),
    27: ("cert_compression", lambda v: sized(u16s(v), ">B")),
    28: ("record_size_limit", lambda v: struct.pack(">H", v)),
    34: ("delegated_credentials", lambda v: sized(u16s(v))),
    43: ("supported_versions", lambda v: sized(u16s(v), ">B")),
    45: ("psk_modes", lambda v: sized(bytes(v), ">B")),
    # The transport makes its own keys, so only their number and lengths count.
    KEY_SHARE: ("key_shares", lambda v: sized(b"".join(
        struct.pack(">H", group) + sized(os.urandom(n) if group != A_GREASE else b"\0" * n) for group, n in v))),
    17613: ("alps", names),
}


def split_hello(raw: str) -> tuple[bytes, list[int], bytes, list[tuple[int, bytes]]]:
    """A recorded hello as what comes before the ciphers, the ciphers, the compression methods and the
    extensions."""
    hello = base64.b64decode(raw)[5:]
    p = 4 + 2 + 32
    p += 1 + hello[p]
    start = hello[4:p]
    n = struct.unpack(">H", hello[p:p + 2])[0]
    ciphers = [c for (c,) in struct.iter_unpack(">H", hello[p + 2:p + 2 + n])]
    p += 2 + n
    compression = hello[p:p + 1 + hello[p]]
    p += len(compression) + 2
    extensions = []
    while p + 4 <= len(hello):
        etype, n = struct.unpack(">HH", hello[p:p + 4])
        extensions.append((etype, hello[p + 4:p + 4 + n]))
        p += 4 + n
    return start, ciphers, compression, extensions


def rewrite_hello(raw: str, learned: dict[str, Any], differs: set[str]) -> bytes:
    """The recorded hello with the fields named in `differs` as visitors send them."""
    start, ciphers, compression, extensions = split_hello(raw)
    if "ciphers" in differs:
        ciphers = learned["ciphers"]
    recorded = dict(extensions)
    order = [e for e, _ in extensions]
    if "extensions" in differs or "extension order" in differs:
        order = learned.get("extension order") or _with(order, learned["extensions"])
    body = b""
    grease = iter([b for e, b in extensions if e in GREASE])
    for etype in order:
        if etype in GREASE:
            content = next(grease, b"\0")
        elif etype in CONTENT and (CONTENT[etype][0] in differs or etype not in recorded):
            field, write = CONTENT[etype]
            content = write(learned[field])
        elif etype in recorded:
            content = recorded[etype]
        else:
            raise Unexplained(f"extension {etype}, whose content no recording has")
        if etype == TRANSPORT_PARAMETERS and "transport parameters" in differs:
            content = rewrite_parameters(content, learned["transport parameters"])
        body += struct.pack(">H", etype) + sized(content)
    hello = start + sized(u16s(ciphers)) + compression + sized(body)
    return b"\x01" + len(hello).to_bytes(3, "big") + hello


def _with(order: list[int], wanted: list[int]) -> list[int]:
    """The recorded extensions a browser that shuffles them still sends, and the new ones among them."""
    new = [e for e in wanted if e not in order]
    kept = [e for e in order if e in wanted or e in GREASE]
    return kept[:-1] + new + kept[-1:]


def rewrite_parameters(content: bytes, learned: dict[int, int | None]) -> bytes:
    """QUIC's transport parameters with the integers visitors send."""
    out, p, seen = b"", 0, set()
    while p < len(content):
        start = p
        pid, p = varint(content, p)
        n, p = varint(content, p)
        p += n
        if pid % 31 != 27 and pid not in learned:
            continue
        seen.add(pid)
        value = learned.get(pid)
        out += content[start:p] if value is None else to_varint(pid) + _sized_varint(to_varint(value))
    for pid in learned.keys() - seen:
        value = learned[pid]
        if value is None:
            raise Unexplained(f"transport parameter {pid}, whose content no recording has")
        out += to_varint(pid) + _sized_varint(to_varint(value))
    return out


def to_varint(value: int) -> bytes:
    for size, prefix in ((1, 0), (2, 1), (4, 2), (8, 3)):
        if value < 1 << (8 * size - 2):
            return (value | prefix << (8 * size - 2)).to_bytes(size, "big")
    raise ValueError(f"{value} does not fit a QUIC integer")


def _sized_varint(value: bytes) -> bytes:
    return to_varint(len(value)) + value


# ---- the visitors' data and a recording in the same words ---------------------------------------

def _known(field: Any) -> Any:
    """A field's value, or None when it is drawn for every connection."""
    return field.get("value") if isinstance(field, dict) and field.get("kind") == "invariant" else None


def _numbered(values: Any) -> Any:
    if isinstance(values, list):
        return [_numbered(v) for v in values]
    return A_GREASE if values == "GREASE" else values


def _learned_hello(fields: dict[str, Any]) -> dict[str, Any]:
    # A field nobody sent is absent, and so is its extension, or fpcollect does not record it for QUIC.
    read = ("legacy_version", "ciphers", "compression", *(name for name, _ in CONTENT.values()))
    out = {name: _numbered(_known(fields[name])) for name in read if name in fields}
    extensions = fields["extensions"]
    out["extensions"] = sorted(_numbered(extensions["value"]))
    # The server name's length is the site's, and the transport parameters are compared one by one.
    skipped = ("GREASE", SERVER_NAME, TRANSPORT_PARAMETERS)
    out["lengths"] = {e["id"]: e["length"]["value"] for e in extensions["lengths"]
                      if e["id"] not in skipped and e["length"]["kind"] == "invariant"}
    if extensions["order"]["kind"] == "invariant":
        out["extension order"] = _numbered(extensions["order"]["value"])
    return out


def _recorded_hello(raw: str, ordered: bool) -> dict[str, Any]:
    _, _, _, extensions = split_hello(raw)
    parsed = parse_client_hello(base64.b64decode(raw)[5:])
    parsed["key_shares"] = [[k["group"], k["len"]] for k in parsed["key_shares"]]
    out = {name: _plain(parsed.get(name)) for name, _ in CONTENT.values()}
    out |= {name: _plain(parsed[name]) for name in ("legacy_version", "ciphers", "compression")}
    out["alps"] = _names(dict(extensions).get(17613))
    out["extensions"] = sorted(_plain(parsed["extensions"]))
    out["lengths"] = {e: len(b) for e, b in extensions if e not in GREASE}
    if ordered:
        out["extension order"] = _plain(parsed["extensions"])
    return out


def _plain(value: Any) -> Any:
    """GREASE as one value."""
    if isinstance(value, list):
        return [_plain(v) for v in value]
    return A_GREASE if value in GREASE else value


def _names(body: bytes | None) -> list[str] | None:
    if body is None:
        return None
    out, p = [], 2
    while p < len(body):
        out.append(body[p + 1:p + 1 + body[p]].decode())
        p += 1 + body[p]
    return out


def _header_order(headers: list[str]) -> list[str]:
    return [h for h in headers if h not in OF_THE_REQUEST and not h.startswith(":")]


def learned(cls: dict[str, Any]) -> dict[str, dict[str, Any]] | None:
    """What most devices of a class send, or None when a part of it is not known yet."""
    if any(cls[part]["status"] != "learned" for part in PARTS):
        return None
    top = {part: cls[part]["variants"][0]["fields"] for part in PARTS}
    # A forwarded order is the web server's and not the browser's.
    wire = next((v["fields"] for v in cls["navigation"]["variants"]
                 if _known(v["fields"]["header_order_source"]) == "wire"), None)
    if wire is None:
        return None
    quic, h2, h3 = top["quic"], top["http2"], top["http3"]
    values = _known(wire["values"])
    return {
        "tls": _learned_hello(top["tls"]),
        "quic": {
            **_learned_hello(quic),
            "transport parameters": {p["id"]: _known(p.get("value")) for p in quic["transport_params"]["parameters"]
                                     if p["id"] != "GREASE"},
            "scid_len": _known(quic["scid_len"]),
            "datagram_sizes": _known(quic["datagram_sizes"]),
        },
        "http2": {
            "settings": _known(h2["settings"]),
            "window_update": _known(h2["window_update"]),
            "pseudo_headers": _known(h2["pseudo_header_order"]),
            "compression": (_known(h2["hpack_path"]), _known(h2["hpack_tie"])),
        },
        "http3": {
            "settings": [s for s in _known(h3["settings"]) if s != "GREASE"],
            "pseudo_headers": _known(h3["pseudo_header_order"]),
        },
        "headers": {
            "order": _header_order(_known(wire["header_order"])),
            **{name: values[name] for name in CONSTANT_HEADERS if name in values},
        },
    }


def recorded(cap: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """The same of a fingerprint file."""
    browser, h2, h3 = cap["browser"]["name"], cap["http2"], cap["http3"]
    parameters = {}
    content = dict(split_hello(h3["raw_client_hello"])[3])[TRANSPORT_PARAMETERS]
    p = 0
    while p < len(content):
        pid, p = varint(content, p)
        n, p = varint(content, p)
        if pid % 31 != 27:
            parameters[pid] = varint(content, p)[0] if 0 < n <= 8 else None
        p += n
    headers = dict(h2["headers"])
    return {
        "tls": _recorded_hello(cap["tls"]["raw_client_hello"], ordered=browser == "firefox"),
        "quic": {**_recorded_hello(h3["raw_client_hello"], ordered=False), "transport parameters": parameters,
                 "scid_len": h3["initial"]["scid_len"], "datagram_sizes": h3["initial"]["datagram_sizes"]},
        "http2": {
            "settings": h2["connection_frames"][0]["settings"],
            "window_update": h2["connection_frames"][1]["increment"],
            "pseudo_headers": [k for k, _ in h2["headers"] if k.startswith(":")],
            "compression": COMPRESSION[browser],
        },
        "http3": {
            "settings": [s for s in h3["settings"] if s[0] != "grease"],
            "pseudo_headers": [k for k, _ in h3["headers"] if k.startswith(":")],
        },
        "headers": {"order": _header_order([k for k, _ in h2["headers"]]),
                    **{name: headers[name] for name in CONSTANT_HEADERS}},
    }


# Chrome adds the round trip time it remembers of a server it has visited.
INITIAL_RTT = 12583


def differences(visitors: dict[str, dict[str, Any]], file: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """By part, the fields visitors send otherwise than the file, with what they send."""
    out: dict[str, dict[str, Any]] = {}
    for part, fields in visitors.items():
        for name, value in fields.items():
            ours = file[part].get(name)
            if name == "lengths":
                ours = {e: n for e, n in ours.items() if e in value}
                value = {e: n for e, n in value.items() if e in ours}  # a new extension is named by "extensions"
            elif name == "transport parameters":
                # An opaque value is known to be there, and not what it is.
                ours = {i: v if value.get(i) is not None else None for i, v in ours.items()
                        if i != INITIAL_RTT or i in value}
            if value != ours:
                out.setdefault(part, {})[name] = value
    return out


# ---- a new version ------------------------------------------------------------------------------

def apply(cap: dict[str, Any], version: str, visitors: dict[str, dict[str, Any]], source: str) -> dict[str, Any]:
    """The recording as `version` sends it, with everything visitors were seen to send differently."""
    browser, major = cap["browser"]["name"], int(version.split(".")[0])
    old_major = cap["browser"]["version"].split(".")[0]
    differs = differences(visitors, recorded(cap))
    new = copy.deepcopy(cap)
    new["browser"]["version"], new["source"] = version, source
    h2, h3 = new["http2"], new["http3"]
    if "tls" in differs:
        hello = rewrite_hello(cap["tls"]["raw_client_hello"], visitors["tls"], set(differs["tls"]))
        parsed = parse_client_hello(hello)
        new["tls"] = {**(shuffled(parsed) if browser == "chrome" else parsed), "raw_client_hello": tls_record(hello)}
    if "quic" in differs:
        hello = rewrite_hello(cap["http3"]["raw_client_hello"], visitors["quic"], set(differs["quic"]))
        parsed, h3["transport_parameters"] = hello_record(hello)
        last = {} if browser == "chrome" else {"extensions_last": parsed["extensions"][-2:]}
        h3["raw_client_hello"], h3["tls"] = tls_record(hello), {**shuffled(parsed), **last}
        h3["initial"] = {k: visitors["quic"][k] for k in ("datagram_sizes", "scid_len")}
    settings = visitors["http2"]["settings"]
    h2["connection_frames"][0]["settings"] = settings
    h2["connection_frames"][1]["increment"] = visitors["http2"]["window_update"]
    h2["akamai"] = "|".join([";".join(f"{i}:{v}" for i, v in settings), str(visitors["http2"]["window_update"]), "0",
                             ",".join(k[1] for k in visitors["http2"]["pseudo_headers"])])
    grease = [s for s in h3["settings"] if s[0] == "grease"]
    h3["settings"] = visitors["http3"]["settings"] + grease
    for part, section in (("http2", h2), ("http3", h3)):
        headers = dict(section["headers"])
        headers |= {k: v for k, v in visitors["headers"].items() if k != "order"}
        headers["user-agent"] = headers["user-agent"].replace(f"/{old_major}.0", f"/{major}.0").replace(
            f"rv:{old_major}.0", f"rv:{major}.0")
        if browser == "chrome":
            headers["sec-ch-ua"] = brands(major)
        order = visitors[part]["pseudo_headers"] + _reordered(
            [k for k in headers if not k.startswith(":")], visitors["headers"]["order"])
        if missing := [k for k in order if k not in headers]:
            raise Unexplained(f"the headers {', '.join(missing)}, whose values no recording has")
        section["headers"] = [[k, headers[k]] for k in order]
    left = differences(visitors, recorded(new))
    if left:
        raise Unexplained(json.dumps(left))
    return new


def _reordered(ours: list[str], order: list[str]) -> list[str]:
    """The headers in the visitors' order, those of the request after the same one as before."""
    if _header_order(ours) == order:
        return ours
    out = list(order)
    for i, name in enumerate(ours):
        if name in OF_THE_REQUEST:
            out.insert(out.index(ours[i - 1]) + 1 if i and ours[i - 1] in out else 0, name)
    return out


def brands(major: int) -> str:
    """The Sec-CH-UA of a Chrome version: Chromium shuffles the list, and makes up the third brand, by the
    version's number (GetGreasedUserAgentBrandVersion in components/embedder_support/user_agent_utils.cc)."""
    odd = " (:-./);=?_"
    made_up = f"Not{odd[major % 11]}A{odd[(major + 1) % 11]}Brand", ("8", "99", "24")[major % 3]
    order = ((0, 1, 2), (0, 2, 1), (1, 0, 2), (1, 2, 0), (2, 0, 1), (2, 1, 0))[major % 6]
    out = [("", "")] * 3
    for place, brand in zip(order, (made_up, ("Chromium", str(major)), ("Google Chrome", str(major))), strict=True):
        out[place] = brand
    return ", ".join(f'"{name}";v="{version}"' for name, version in out)


def learn(classes: list[dict[str, Any]], directory: Path) -> list[str]:
    """Bring the fingerprints in `directory` up to what visitors send. Returns what could not be."""
    problems: list[str] = []
    newest: dict[str, dict[str, str]] = json.loads((directory / "newest.json").read_text())
    for browser in BROWSERS:
        mine = [c for c in classes if c["class"]["browser"] == browser and c["class"]["form_factor"] == "desktop"
                and c["class"]["os"] in ("windows", "macos", "linux")]
        for cls in sorted(mine, key=lambda c: (numbers(c["class"]["version"]), c["class"]["os"])):
            version, os_name = cls["class"]["version"], cls["class"]["os"]
            label = f"{browser} {version} on {os_name}"
            visitors = learned(cls)
            if visitors is None:
                print(f"{label}: not every part of it was seen from enough visitors yet")
                continue
            files = {numbers(p.stem.split("-")[1]): p for p in directory.glob(f"{browser}-*.json")}
            same = max((v for v in files if v[0] == numbers(version)[0]), default=None)
            if same is not None:
                name = files[same].stem
                wrong = differences(visitors, recorded(json.loads(files[same].read_text())))
                if wrong:
                    problems.append(f"{label}: visitors do not send what {name} has: {json.dumps(wrong)}")
                    continue
                print(f"{label}: visitors send what {name} has")
            elif numbers(version) < max(files):
                continue
            else:
                template = files[max(files)]
                source = (f"{template.stem}, with what visitors on {browser} {version} send otherwise "
                          f"(fp-netprint, {cls['window']['from']} to {cls['window']['to']})")
                try:
                    cap = apply(json.loads(template.read_text()), version, visitors, source)
                except Unexplained as e:
                    problems.append(f"{label}: visitors send {e}")
                    continue
                name = f"{browser}-{version}"
                (directory / f"{name}.json").write_text(json.dumps(cap, indent=2) + "\n")
                print(f"{label}: new, from {template.stem}")
            current = newest[browser].get(os_name)
            if current is None or numbers(name.split("-")[1]) > numbers(current.split("-")[1]):
                newest[browser][os_name] = name
    (directory / "newest.json").write_text(json.dumps(newest, indent=2, sort_keys=True) + "\n")
    return problems


def read(path: Path) -> list[dict[str, Any]]:
    """The class files of a netprint.tar, in the order of their names."""
    with tarfile.open(path) as tar:
        members = sorted((m for m in tar if m.isfile() and "/classes/" in m.name), key=lambda m: m.name)
        return [json.load(f) for m in members if (f := tar.extractfile(m)) is not None]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("netprint", type=Path, help="the netprint.tar of an fp-process release")
    problems = learn(read(parser.parse_args().netprint), FINGERPRINTS)
    if problems:
        raise SystemExit("\n".join(problems))


if __name__ == "__main__":
    main()
