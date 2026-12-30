"""Records the network fingerprint of stock Firefox and Chrome releases into camoureq/fingerprints/.

    python scripts/capture_browsers.py firefox-162.0.2 chrome-159.0.8154.112

This is done by hand, when scripts/learn_fingerprints.py says that visitors send something the recordings
do not have. New versions otherwise come from the visitors.

Each release is downloaded from Mozilla or Google, checked against the checksum published with it and run
on Linux with a new profile, Firefox headless and Chrome in a virtual display (Xvfb), because a headless
Chrome says so in its headers. It opens a page on the servers the tests use (tests/tlscatcher.py and
tests/quiccatcher.py), which records its TLS, HTTP/2, QUIC and HTTP/3 handshakes. A capture is written
only if it agrees with what browserforge recorded from real devices on that version.
"""

from __future__ import annotations

import argparse
import base64
import configparser
import hashlib
import json
import os
import re
import signal
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import urllib.request
from pathlib import Path
from typing import Any

from browserforge import Generator, RestrictiveConstraints
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))

from quiccatcher import QuicCatcher  # noqa: E402
from tlscatcher import GREASE, TlsCatcher  # noqa: E402

FINGERPRINTS = ROOT / "camoureq" / "fingerprints"
RELEASES = "https://archive.mozilla.org/pub/firefox/releases"
CHROME_REPOSITORY = "https://dl.google.com/linux/chrome/deb"
TIMEOUT = 60
PRE_SHARED_KEY = 41

# None of these change a handshake. The first keeps HTTP/3 on although the profile trusts the local
# servers' own authority; the second keeps DNS over HTTPS off, as in the other captures (Firefox sends
# a GREASE ECH extension without it); the rest stop first-run pages and background requests.
PREFS: dict[str, Any] = {
    "network.http.http3.disable_when_third_party_roots_found": False,
    "network.trr.mode": 5,
    "browser.aboutwelcome.enabled": False,
    "browser.startup.homepage_override.mstone": "ignore",
    "datareporting.policy.dataSubmissionEnabled": False,
    "network.captive-portal-service.enabled": False,
    "network.connectivity-service.enabled": False,
}


class Disagreement(Exception):
    """A capture differs from what real devices on the same browser version send."""


def numbers(version: str) -> tuple[int, ...]:
    return tuple(int(n) for n in version.split("."))


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=TIMEOUT) as r:
        return bytes(r.read())


def chrome_package() -> tuple[str, str, str]:
    """The version, path and SHA-256 of the stable Chrome in Google's package repository, which lists the
    newest one only."""
    for entry in fetch(f"{CHROME_REPOSITORY}/dists/stable/main/binary-amd64/Packages").decode().split("\n\n"):
        fields = dict(re.findall(r"^([\w-]+): (.*)$", entry, re.MULTILINE))
        if fields.get("Package") == "google-chrome-stable":
            return fields["Version"].split("-")[0], fields["Filename"], fields["SHA256"]
    raise ValueError("Google's package repository lists no stable Chrome")


def install_chrome(version: str, directory: Path) -> Path:
    """Google's Linux build of `version`, unpacked in `directory`."""
    newest, filename, sha256 = chrome_package()
    if version != newest:
        raise ValueError(f"Google publishes a checksum for Chrome {newest} only, not {version}")
    archive = fetch(f"{CHROME_REPOSITORY}/{filename}")
    if hashlib.sha256(archive).hexdigest() != sha256:
        raise ValueError(f"{filename} does not match the checksum in Google's package list")
    path = directory / "chrome.deb"
    path.write_bytes(archive)
    subprocess.run(["dpkg-deb", "-x", path, directory], check=True)
    return directory / "opt" / "google" / "chrome" / "chrome"


def install(version: str, directory: Path) -> Path:
    """Mozilla's Linux build of `version`, unpacked in `directory`."""
    name = f"linux-x86_64/en-US/firefox-{version}.tar.xz"
    archive = fetch(f"{RELEASES}/{version}/{name}")
    sums = fetch(f"{RELEASES}/{version}/SHA512SUMS").decode().splitlines()
    if f"{hashlib.sha512(archive).hexdigest()}  {name}" not in sums:
        raise ValueError(f"{name} does not match Mozilla's SHA512SUMS")
    path = directory / "firefox.tar.xz"
    path.write_bytes(archive)
    with tarfile.open(path) as tar:
        tar.extractall(directory, filter="data")
    return directory / "firefox"


def record(firefox: Path, directory: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """The TCP and the QUIC connection of one navigation, each with the request that carries a cookie.

    The page sets a cookie and redirects to itself, first without and then with an offer of HTTP/3, so
    the same navigation is sent with the cookie over HTTP/2 and over HTTP/3. While Firefox is still
    checking the offer, a request can go over HTTP/3 without the Alt-Used header every later one has,
    so the page redirects until it has seen that header."""
    done = threading.Event()

    def over_tcp(headers: list[list[str]]) -> tuple[int, list[tuple[str, str]], bytes]:
        if "cookie" not in dict(headers):
            return 302, [("location", "/"), ("set-cookie", f"cf_clearance={'x' * 40}; Path=/; Secure")], b""
        return 302, [("location", "/"), ("alt-svc", f'h3=":{tcp.port}"')], b""

    def over_quic(headers: list[list[str]]) -> tuple[int, list[tuple[str, str]], bytes]:
        if "alt-used" not in dict(headers):
            return 302, [("location", "/")], b""
        done.set()
        return 200, [], b"ok"

    tcp = TlsCatcher(responder=over_tcp)
    udp = QuicCatcher(*map(str, tcp.certificate), port=tcp.port, responder=over_quic)
    policies = firefox / "distribution" / "policies.json"
    policies.parent.mkdir(exist_ok=True)
    policies.write_text(json.dumps({"policies": {
        "Certificates": {"Install": [str(tcp.authority)]}, "DisableAppUpdate": True, "DisableTelemetry": True}}))
    profile = directory / "profile"
    profile.mkdir()
    (profile / "user.js").write_text("".join(
        f"user_pref({json.dumps(k)}, {json.dumps(v)});\n" for k, v in PREFS.items()))
    browser = subprocess.Popen(
        [firefox / "firefox", "--headless", "--no-remote", "--profile", profile, f"https://localhost:{tcp.port}/"])
    try:
        if not done.wait(TIMEOUT):
            raise TimeoutError(f"Firefox did not reach the local site over HTTP/3 in {TIMEOUT} s; over TCP it sent "
                               f"{[r['headers'] for c in tcp.connections for r in c['requests']]}")
    finally:
        browser.terminate()
        browser.wait(TIMEOUT)
        udp.close()
        tcp.close()
    return (next(c for c in tcp.connections if c["requests"]), next(c for c in udp.connections if c["requests"]))


def record_chrome(chrome: Path, directory: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """The same two connections for Chrome, which takes HTTP/3 from a local server only when told to, so
    each comes from a run of its own. The page is opened a second time from the command line, as a
    navigation of its own, and then carries the cookie the first one set."""
    read, write = os.pipe()
    display = subprocess.Popen(["Xvfb", "-displayfd", str(write), "-nolisten", "tcp"], pass_fds=[write])
    os.close(write)
    try:
        with os.fdopen(read) as f:
            env = {**os.environ, "DISPLAY": f":{f.readline().strip()}"}
        env.pop("WAYLAND_DISPLAY", None)
        return (_chrome_connection(chrome, directory / "h2", env, quic=False),
                _chrome_connection(chrome, directory / "h3", env, quic=True))
    finally:
        display.terminate()
        display.wait(TIMEOUT)


def _chrome_connection(chrome: Path, profile: Path, env: dict[str, str], quic: bool) -> dict[str, Any]:
    opened, done = threading.Event(), threading.Event()

    def respond(headers: list[list[str]]) -> tuple[int, list[tuple[str, str]], bytes]:
        sent = dict(headers)
        if sent.get("sec-fetch-dest") == "document":
            (done if "cookie" in sent else opened).set()
        return 200, [("content-type", "text/html"), ("set-cookie", f"cf_clearance={'x' * 40}; Path=/; Secure")], \
            b"<link rel=icon href='data:,'>"

    tcp = TlsCatcher(responder=respond)
    udp = QuicCatcher(*map(str, tcp.certificate), port=tcp.port, responder=respond)
    key = x509.load_pem_x509_certificate(tcp.certificate[0].read_bytes()).public_key()
    pin = base64.b64encode(hashlib.sha256(key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).digest())
    command = [
        str(chrome), "--no-sandbox", f"--user-data-dir={profile}", "--no-first-run", "--no-default-browser-check",
        "--disable-background-networking", "--disable-component-update", "--lang=en-US",
        "--host-resolver-rules=MAP localhost 127.0.0.1", f"--ignore-certificate-errors-spki-list={pin.decode()}",
        *([f"--origin-to-force-quic-on=localhost:{tcp.port}"] if quic else ["--disable-quic"]),
        f"https://localhost:{tcp.port}/",
    ]
    browser = subprocess.Popen(command, env=env, start_new_session=True)
    try:
        if not opened.wait(TIMEOUT):
            raise TimeoutError(f"Chrome did not open the local site in {TIMEOUT} s")
        # Hands the address to the running browser and exits.
        subprocess.run(command, env=env, check=True, timeout=TIMEOUT)
        if not done.wait(TIMEOUT):
            raise TimeoutError(f"Chrome did not open the local site again in {TIMEOUT} s")
    finally:
        os.killpg(browser.pid, signal.SIGTERM)
        browser.wait(TIMEOUT)
        udp.close()
        tcp.close()
    connections = (udp if quic else tcp).connections
    connection = next((c for c in connections if len(c["requests"]) > 1), None)
    if connection is None:  # Chrome may take either of the connections it opened ahead for the second page
        raise RuntimeError("Chrome opened the two pages on two connections; record it again")
    # Chrome connects ahead of the request, and the later connections resume the first one's session.
    first = next(c for c in connections if PRE_SHARED_KEY not in c["hello"]["extensions"])
    return {**connection, "hello": first["hello"], "hello_bytes": first["hello_bytes"]}


def capture(name: str, version: str, source: str, tcp: dict[str, Any], quic: dict[str, Any]) -> dict[str, Any]:
    """The capture file's content for two recorded connections."""
    first_request, request = tcp["requests"][:2]
    quic_request = next(r for r in quic["requests"] if "cookie" in dict(r["headers"])
                        and (name == "chrome" or "alt-used" in dict(r["headers"])))
    # NSS shuffles the QUIC extensions but the last two on every connection.
    quic_hello = {**shuffled(quic["hello"]), "extensions_last": quic["hello"]["extensions"][-2:]}
    tcp_hello = tcp["hello"]
    if name == "chrome":
        quic_hello, tcp_hello = shuffled(quic["hello"]), shuffled(tcp["hello"])
    first = quic["initials"][0]
    return {
        "browser": {"name": name, "version": version},
        "source": f"{source}, on Linux, captured by scripts/capture_browsers.py",
        "tls": {**tcp_hello, "raw_client_hello": tls_record(tcp["hello_bytes"])},
        "http2": {
            "connection_frames": tcp["frames"][:2],
            "akamai": request["akamai"],
            "headers_priority": request["priority"],
            "headers": _template(request["headers"]),
            "streams": [first_request["stream"], request["stream"]],
            "stream_window_update": request.get("window_update", 0),
            # How HPACK writes the fields of the connection's first request and of the one above.
            "representations": [first_request["representations"], request["representations"]],
        },
        "http3": {
            "raw_client_hello": tls_record(quic["hello_bytes"]),
            "tls": quic_hello,
            "transport_parameters": quic["transport_parameters"],
            "settings": quic["settings"],
            "headers": _template(quic_request["headers"]),
            "representations": quic_request["representations"],
            "initial": {"datagram_sizes": quic["datagrams"],
                        # The destination connection ID's length and the first packet's number, and with
                        # it the number's length, are drawn anew on every connection.
                        "scid_len": first["scid_len"]},
        },
    }


def shuffled(hello: dict[str, Any]) -> dict[str, Any]:
    """A hello whose extensions are in a new order on every connection: they are kept sorted, without the
    JA3, which is their order. GREASE values, drawn anew as well, are kept as one of them."""
    out = {k: [_ungreased(v) for v in values] if isinstance(values, list) else values
           for k, values in hello.items() if not k.startswith("ja3")}
    out["extensions"] = sorted(out["extensions"])
    out["extension_lengths"] = {k: n for k, n in out["extension_lengths"].items() if int(k) not in GREASE}
    return out


def _ungreased(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _ungreased(v) for k, v in value.items()}
    return min(GREASE) if value in GREASE else value


def tls_record(hello: bytes) -> str:
    """A ClientHello as the TLS record it is sent in over TCP, which is how the transport reads both."""
    return base64.b64encode(b"\x16\x03\x01" + struct.pack(">H", len(hello)) + hello).decode()


def _template(headers: list[list[str]]) -> list[list[str]]:
    own = {":authority": "<host>", "alt-used": "<host>", "cookie": "<cookie>"}
    return [[k, own.get(k, v)] for k, v in headers]


def fingerprints(cap: dict[str, Any]) -> dict[str, str]:
    """The capture's values as browserforge spells them, by browserforge's name."""
    def pseudo(headers: list[list[str]]) -> str:
        return ",".join(k for k, _ in headers if k.startswith(":"))

    settings = ";".join("GREASE" if i == "grease" else f"{i}:{v}" for i, v in cap["http3"]["settings"])
    return {
        "network.http2": f"{cap['http2']['akamai'].rsplit('|', 1)[0]}|{pseudo(cap['http2']['headers'])}",
        "network.http3": f"{settings}|{pseudo(cap['http3']['headers'])}",
        # The catchers compute both JA4s with TCP's leading "t"; QUIC's is "q".
        "network.quic.ja4": "q" + cap["http3"]["tls"]["ja4"][1:],
    }


def check(cap: dict[str, Any], generator: Any) -> list[str]:
    """Hold a capture to what browserforge recorded from most real desktops on that version. Returns the
    names it compared: none for a release too new to be in the data."""
    browser, version = cap["browser"]["name"], cap["browser"]["version"]
    compared, wrong = [], []
    for name, captured in fingerprints(cap).items():
        try:
            seen = generator.trace(name, browser=browser, device="desktop",
                                   conditions={"client.browserVersion": numbers(version)[0]})
        except RestrictiveConstraints:
            continue
        # None: the device's connection did not show it, as when it did not use HTTP/3.
        real = next((value for value, _ in seen if value is not None), None)
        if real is None:
            continue
        compared.append(name)
        if captured != real:
            wrong.append(f"{name}\n  captured:     {captured}\n  real devices: {real}")
    if wrong:
        raise Disagreement(f"{browser} {version} does not match browserforge's real devices:\n" + "\n".join(wrong))
    return compared


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("releases", nargs="+", help="releases, such as firefox-162.0.2 or chrome-159.0.8154.112")
    args = parser.parse_args()
    releases = [tuple(r.split("-", 1)) for r in args.releases]
    generator = Generator()
    for name, version in releases:
        with tempfile.TemporaryDirectory(prefix="camoureq-capture-", ignore_cleanup_errors=True) as tmp:
            directory = Path(tmp)
            if name == "chrome":
                chrome_path = install_chrome(version, directory)
                source = f"Chrome {version}, Google's stable release build"
                recorded = record_chrome(chrome_path, directory)
            else:
                firefox = install(version, directory)
                ini = configparser.ConfigParser()
                ini.read(firefox / "application.ini")
                if ini["App"]["Version"] != version:
                    raise ValueError(f"asked Mozilla for Firefox {version}, got {ini['App']['Version']}")
                source = f"Firefox {version}, Mozilla's release build {ini['App']['BuildID']}, headless"
                recorded = record(firefox, directory)
            cap = capture(name, version, source, *recorded)
        compared = check(cap, generator)
        path = FINGERPRINTS / f"{name}-{version}.json"
        path.write_text(json.dumps(cap, indent=2) + "\n")
        print(f"{path.relative_to(ROOT)}: "
              + (f"agrees with real devices on {', '.join(compared)}" if compared
                 else "browserforge has no devices on this version yet, so it was not cross-checked"))


if __name__ == "__main__":
    main()
