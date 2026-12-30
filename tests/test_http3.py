"""HTTP/3 as Firefox reaches it: after an Alt-Svc offer, directly or through a proxy that carries UDP."""

import time

import pytest
from quiccatcher import QuicCatcher
from servers import Socks5
from tlscatcher import TlsCatcher

import camoureq
from camoureq.session import NO_UDP_PROXY


@pytest.fixture
def h3_site():
    tcp = TlsCatcher(alt_svc=True)
    udp = QuicCatcher(*map(str, tcp.certificate), port=tcp.port)
    yield tcp, udp
    udp.close()
    tcp.close()


@pytest.fixture
def socks():
    s = Socks5()
    yield s
    s.close()


def twice(session, port):
    url = f"https://localhost:{port}/"
    return session.get(url), session.get(url)


def test_a_socks5_proxy_carries_http3(h3_site, socks):
    tcp, udp = h3_site
    with camoureq.Session(proxy=socks.url, verify=False) as s:
        first, second = twice(s, tcp.port)
    assert (first.protocol, second.protocol, second.text) == ("h2", "h3", "ok")
    assert ("127.0.0.1", tcp.port) in socks.udp_targets
    assert len(udp.connections) == 1


def test_an_http_proxy_stays_on_tcp_and_says_why(h3_site, sites):
    tcp, udp = h3_site
    with camoureq.Session(proxy=sites.proxy, verify=False) as s:
        first, second = twice(s, tcp.port)
    assert (first.protocol, second.protocol, second.text) == ("h2", "h2", "ok")
    assert (first.http3_unavailable, second.http3_unavailable) == (NO_UDP_PROXY, NO_UDP_PROXY)
    assert udp.connections == []


def test_an_offer_nothing_answers_falls_back_to_tcp_and_is_not_retried():
    tcp = TlsCatcher(alt_svc=True)
    try:
        with camoureq.Session(verify=False) as s:
            first, second = twice(s, tcp.port)
            started = time.monotonic()
            third = s.get(f"https://localhost:{tcp.port}/")
            took = time.monotonic() - started
    finally:
        tcp.close()
    assert [r.protocol for r in (first, second, third)] == ["h2", "h2", "h2"]
    assert took < 1  # the failed alternative is not tried again, so no second handshake timeout
