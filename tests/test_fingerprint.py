"""Each supported browser version's handshake, as camoureq sends it, against a recording of the browser.

The recordings in camoureq/fingerprints/ were taken from the browsers themselves against these same local
servers, over HTTP/2 and then, once the server offered it in Alt-Svc, over HTTP/3. What a browser draws
anew for every connection is held to the values it draws from.
"""

import struct

import pytest
from quiccatcher import QuicCatcher
from tlscatcher import GREASE, TlsCatcher

import camoureq
from camoureq.profiles import capture
from scripts.capture_browsers import shuffled

SERVER_NAME = 0
# The extensions whose length Chrome draws: ECH, and the transport parameters with their GREASE of 0 to 15 bytes.
DRAWN_LENGTH = ("65037", "57")
# Transport parameters: the version list has a GREASE version in it, and Chrome adds a round trip time it
# remembers of the server.
VERSION_INFORMATION, INITIAL_RTT = 17, 12583
FIREFOX = [name for name in camoureq.BROWSERS if name.startswith("firefox-")]
CHROME = [name for name in camoureq.BROWSERS if name.startswith("chrome-")]


@pytest.fixture
def catcher():
    c = TlsCatcher()
    yield c
    c.close()


@pytest.fixture
def h3_site():
    """One origin on TCP and UDP that offers HTTP/3 in Alt-Svc, as a site does."""
    tcp = TlsCatcher(alt_svc=True)
    udp = QuicCatcher(*map(str, tcp.certificate), port=tcp.port)
    yield tcp, udp
    udp.close()
    tcp.close()


def expected_headers(template, session, host):
    """The recorded request with this session's user agent and the test's host and cookie. The recordings
    were taken on Linux, so a Chrome session on Linux must send the recorded user agent itself."""
    own = {":authority": host, "alt-used": host, "cookie": "cf_clearance=x"}
    if session.browser in FIREFOX:
        own["user-agent"] = session.user_agent
    return [[k, own.get(k, v)] for k, v in template]


def without_drawn_lengths(hello):
    """A hello Chrome shuffles, in a fixed order and without the lengths it draws."""
    hello = shuffled(hello)
    hello["extension_lengths"] = {k: n for k, n in hello["extension_lengths"].items() if k not in DRAWN_LENGTH}
    assert hello.pop("ech_len") in (186, 218, 250, 282)
    return {k: v for k, v in hello.items() if k != "raw_client_hello"}


@pytest.mark.parametrize("version", camoureq.BROWSERS)
def test_http2_matches_the_capture(catcher, version):
    ref = capture(version)
    with camoureq.Session(browser=version, os="linux", verify=False) as s:
        s.cookies.set("cf_clearance", "x", domain="localhost")
        r = s.get(f"https://localhost:{catcher.port}/")
    assert (r.text, r.protocol) == ("ok", "h2")
    (conn,) = catcher.connections
    hello, req = conn["hello"], conn["requests"][0]

    if version in CHROME:
        assert without_drawn_lengths(hello) == without_drawn_lengths(ref["tls"])
    else:
        assert {k: hello.get(k) for k in ref["tls"] if k != "raw_client_hello"} == {
            k: v for k, v in ref["tls"].items() if k != "raw_client_hello"}
    assert req["akamai"] == ref["http2"]["akamai"]
    assert conn["frames"][:2] == ref["http2"]["connection_frames"]
    assert req["priority"] == ref["http2"]["headers_priority"]
    assert req["headers"] == expected_headers(ref["http2"]["headers"], s, f"localhost:{catcher.port}")


@pytest.mark.parametrize("version", camoureq.BROWSERS)
def test_http3_matches_the_capture(h3_site, version):
    tcp, udp = h3_site
    ref = capture(version)["http3"]
    with camoureq.Session(browser=version, os="linux", verify=False) as s:
        s.cookies.set("cf_clearance", "x", domain="localhost")
        first = s.get(f"https://localhost:{tcp.port}/")
        second = s.get(f"https://localhost:{tcp.port}/")
    # As in the browsers, the first request goes over TCP and the Alt-Svc it brings back moves the next to QUIC.
    assert (first.protocol, second.protocol) == ("h2", "h3")
    assert second.http3_unavailable is None
    (conn,) = udp.connections
    hello, initials = conn["hello"], conn["initials"]

    assert conn["settings"] == ref["settings"]
    assert conn["requests"][0]["headers"] == expected_headers(ref["headers"], s, f"localhost:{tcp.port}")
    assert conn["datagrams"] == ref["initial"]["datagram_sizes"]
    assert {i["scid_len"] for i in initials} == {ref["initial"]["scid_len"]}

    if version in CHROME:
        assert without_drawn_lengths(hello) == without_drawn_lengths(ref["tls"])
        assert fixed_parameters(conn) == fixed_parameters(ref)
        assert [(i["pn"], i["pn_len"], i["dcid_len"]) for i in initials] == [(1, 1, 8), (2, 2, 8)]
        assert_chrome_layout(len(conn["hello_bytes"]), initials)
        return
    order = ("extensions", "extensions_last")
    assert {k: hello[k] for k in ref["tls"] if k not in order} == {
        k: v for k, v in ref["tls"].items() if k not in order}
    assert sorted(hello["extensions"]) == ref["tls"]["extensions"]
    assert hello["extensions"][-2:] == ref["tls"]["extensions_last"]
    assert conn["transport_parameters"] == ref["transport_parameters"]
    assert [[(f["offset"], f["len"]) for f in i["frames"]] for i in initials] == firefox_layout(conn["hello_bytes"])


@pytest.mark.parametrize("version", camoureq.BROWSERS)
def test_headers_are_compressed_as_the_browser_compresses_them(catcher, h3_site, version):
    """Held to the browser's newest recording: the oldest ones do not have this, and it has not changed."""
    tcp, udp = h3_site
    ref = capture((CHROME if version in CHROME else FIREFOX)[-1])
    for port in (catcher.port, tcp.port):
        with camoureq.Session(browser=version, os="linux", verify=False) as s:
            s.get(f"https://localhost:{port}/")
            s.cookies.set("cf_clearance", "x" * 40, domain="localhost")
            s.get(f"https://localhost:{port}/")
    (h2,), (h3,) = catcher.connections, udp.connections
    assert [r["representations"] for r in h2["requests"]] == ref["http2"]["representations"]
    assert [r["stream"] for r in h2["requests"]] == ref["http2"]["streams"]
    # The second request's window update may still be on its way when its response is read.
    assert h2["requests"][0].get("window_update", 0) == ref["http2"]["stream_window_update"]
    assert [r["representations"] for r in h3["requests"]] == [ref["http3"]["representations"]]


def exchange(catcher, **request):
    """What the catcher records of a request, Firefox's by default, on a connection that has had one already."""
    with camoureq.Session(browser=request.pop("browser", "firefox"), verify=False) as s:
        s.get(f"https://localhost:{catcher.port}/")
        for cookie in request.pop("cookies", []):
            s.cookies.set(*cookie, domain="localhost")
        s.request(request.pop("method", "GET"), f"https://localhost:{catcher.port}/", **request)
    return catcher.connections[-1]["requests"][1]


def written(request, name):
    fields = [r for r in request["representations"] if not r.startswith("table size")]
    return [how for (k, _), how in zip(request["headers"], fields, strict=True) if k == name]


# The four tests below hold what a navigation does not show, as Firefox 162.0.2 did it when a page sent
# the same requests to a local server. The rules are in Http2Compression.cpp and Http2StreamBase.cpp.
@pytest.mark.parametrize(("value", "how"), [
    ("{}" * 6, "incremental, new name"),  # Huffman codes although they are longer than the text
    ("a" * 2013, "incremental, new name"),  # an entry of half the dynamic table
    ("a" * 2014, "without, new name"),
])
def test_a_header_is_written_as_firefox_writes_it(catcher, value, how):
    assert written(exchange(catcher, headers={"x-b": value}), "x-b") == [how]


def test_a_cookie_under_20_bytes_is_never_indexed(catcher):
    request = exchange(catcher, cookies=[("a", "x" * 17), ("b", "x" * 18)])
    assert written(request, "cookie") == ["never, name 32", "incremental, name 32"]


def test_large_requests_are_cut_into_firefox_s_frames(catcher):
    request = exchange(catcher, method="POST", headers={"x-big": "~" * 20000}, data="z" * 40000)
    # The first frame's 5 priority bytes count towards the 16384 a peer accepts.
    assert request["header_frames"][0] == 16384 and len(request["header_frames"]) == 2
    assert request["body_frames"] == [16000, 16000, 8000]


def test_large_requests_are_cut_into_chrome_s_frames(catcher):
    # As Chrome 159 sent the same requests to a local server.
    request = exchange(catcher, method="POST", browser="chrome", headers={"x-big": "~" * 40000}, data="z" * 40000)
    assert request["header_frames"][:2] == [16374, 16374] and len(request["header_frames"]) == 3
    assert request["body_frames"] == [16375, 16375, 7250]


@pytest.mark.parametrize("size", [0, 4096, 65536])
def test_every_table_size_the_server_sets_is_announced(size):
    catcher = TlsCatcher(settings=((1, size),))
    try:
        exchange(catcher)
        requests = catcher.connections[-1]["requests"]
    finally:
        catcher.close()
    # The first request may leave before the server's settings arrive.
    announced = [r for request in requests for r in request["representations"] if r.startswith("table size")]
    assert announced == [f"table size {size}"]


@pytest.mark.parametrize("browser", ["chrome", "firefox"])
def test_the_http3_hello_is_shuffled_on_every_connection(h3_site, browser):
    tcp, udp = h3_site
    for _ in range(4):
        with camoureq.Session(browser=browser, verify=False) as s:
            s.get(f"https://localhost:{tcp.port}/")
            s.get(f"https://localhost:{tcp.port}/")
    orders = {tuple(e for e in c["hello"]["extensions"] if e not in GREASE) for c in udp.connections}
    assert len(udp.connections) == 4 and len(orders) > 1


def test_chrome_draws_its_hello_anew_for_every_connection(h3_site):
    tcp, udp = h3_site
    for _ in range(16):
        with camoureq.Session(browser="chrome", verify=False) as s:
            s.get(f"https://localhost:{tcp.port}/")
            s.get(f"https://localhost:{tcp.port}/")
    tcp_hellos = [c["hello"] for c in tcp.connections if c["requests"]]
    quic_hellos = [c["hello"] for c in udp.connections]
    assert len(tcp_hellos) == len(quic_hellos) == 16
    for hellos in (tcp_hellos, quic_hellos):
        assert len({tuple(e for e in h["extensions"] if e not in GREASE) for h in hellos}) > 1
        assert len({h["ech_len"] for h in hellos}) > 1
    assert len({tuple(h["ciphers"]) for h in tcp_hellos}) > 1  # the GREASE cipher
    parameters = [[i for i, _ in c["transport_parameters"] if i < 10**6] for c in udp.connections]
    assert len(set(map(tuple, parameters))) > 1


def test_the_initial_connection_id_has_firefox_s_random_length(h3_site):
    """neqo draws 8 to 20 bytes, 8 more than half of the time (ConnectionId::generate_initial)."""
    tcp, udp = h3_site
    for _ in range(40):
        with camoureq.Session(browser="firefox", verify=False) as s:
            s.get(f"https://localhost:{tcp.port}/")
            s.get(f"https://localhost:{tcp.port}/")
    lengths = [c["initials"][0]["dcid_len"] for c in udp.connections]
    assert len(lengths) == 40 and min(lengths) == 8 < max(lengths) <= 20


def test_the_first_packet_number_is_drawn_as_firefox_draws_it(h3_site):
    """neqo starts at 1 to 32, and one time in eight at up to 1024 (CryptoStates::init), and writes the
    number in as few bytes as hold the one after it."""
    tcp, udp = h3_site
    for _ in range(20):
        with camoureq.Session(browser="firefox", verify=False) as s:
            s.get(f"https://localhost:{tcp.port}/")
            s.get(f"https://localhost:{tcp.port}/")
    flights = [c["initials"] for c in udp.connections]
    starts = [flight[0]["pn"] for flight in flights]
    assert len(starts) == 20 and len(set(starts)) > 1 and 1 <= min(starts) and max(starts) <= 1024
    for flight, start in zip(flights, starts, strict=True):
        assert [i["pn"] for i in flight] == list(range(start, start + len(flight)))
        assert [i["pn_len"] for i in flight] == [1 if i["pn"] < 255 else 2 for i in flight]


def fixed_parameters(connection):
    """Chrome's transport parameters in a fixed order, without those it draws or remembers."""
    drawn = (VERSION_INFORMATION, INITIAL_RTT)
    return sorted([i, v] for i, v in connection["transport_parameters"] if i < 10**6 and i not in drawn)


def assert_chrome_layout(length, initials):
    """quiche puts the first 55 to 86 bytes of the ClientHello and its end into the first packet and the
    middle into the second, both cut into pieces at random among PING frames and padding."""
    packets = [sorted((f["offset"], f["offset"] + f["len"]) for f in i["frames"] if f["type"] == "CRYPTO")
               for i in initials]
    covered = [_joined(pieces) for pieces in packets]
    (start, head), (tail, end) = covered[0]
    assert (start, end) == (0, length) and 55 <= head <= 86 and covered[1] == [(head, tail)]
    assert head + end - tail == (length + 5 + 1) // 2 - 5  # both packets as full as each other
    for i in initials:
        assert 2 <= sum(f["type"] == "PING" for f in i["frames"]) <= 10
    assert len(packets[0]) + len(packets[1]) > 3


def _joined(pieces):
    out = [pieces[0]]
    for start, end in pieces[1:]:
        if start == out[-1][1]:
            out[-1] = (out[-1][0], end)
        else:
            out.append((start, end))
    return out


def firefox_layout(hello: bytes) -> list[list[tuple[int, int]]]:
    """Where neqo puts the ClientHello in its two Initial packets: cut in half at the middle of the
    server name, the first packet carrying the end and then the start, the second the middle."""
    length, half = len(hello), (len(hello) + 1) // 2
    cut = _server_name_middle(hello)
    start = cut if cut + half <= length else cut - half
    return [[(start + half, length - start - half), (0, start)], [(start, half)]]


def _server_name_middle(hello: bytes) -> int:
    p = 4 + 2 + 32
    p += 1 + hello[p]
    p += 2 + struct.unpack(">H", hello[p:p + 2])[0]
    p += 1 + hello[p]
    p += 2
    while True:
        etype, elen = struct.unpack(">HH", hello[p:p + 4])
        if etype == SERVER_NAME:
            name_len = struct.unpack(">H", hello[p + 7:p + 9])[0]
            return p + 9 + name_len // 2
        p += 4 + elen


@pytest.mark.parametrize("browser", ["firefox-999.0", "159.0", "safari"])
def test_an_unknown_browser_is_refused(browser):
    with pytest.raises(camoureq.UnsupportedBrowser, match=browser):
        camoureq.Session(browser=browser)
