import dataclasses
import socket
import threading
from collections import Counter

import pytest
from browserforge import Generator
from servers import CHALLENGES, EXIT_IP, UA, host

import camoureq
from camoureq import identity
from camoureq.profiles import FIREFOX_VERSIONS, NEWEST

SOLVABLE = ["cloudflare", "datadome", "aws_waf", "perimeterx", "imperva"]
DETECTED_ONLY = sorted(CHALLENGES.keys() - SOLVABLE)


def test_an_open_site_is_fetched_through_the_proxy(sites):
    with camoureq.Session(proxy=sites.proxy) as s:
        r = s.get("http://open.shop.example/products")
    assert (r.status_code, r.text, r.blocked, r.vendor) == (200, "<h1>Products</h1>", False, None)
    assert sites.requests[-1]["proxy_user"] == "user:pass"


def test_response_headers_keep_the_server_s_order_and_spelling(sites):
    with camoureq.Session(proxy=sites.proxy) as s:
        r = s.get("http://open.shop.example/products")
    assert [k for k, _ in r.headers.multi_items()] == ["Server", "Date", "content-type", "content-length"]


def test_a_compressed_body_is_decoded(sites):
    with camoureq.Session(proxy=sites.proxy) as s:
        assert s.get("http://open.shop.example/gzip").text == "<h1>Products</h1>"


def test_a_redirect_is_followed_with_the_cookie_it_set(sites):
    with camoureq.Session(proxy=sites.proxy) as s:
        r = s.get("http://open.shop.example/login")
    assert (r.status_code, r.url) == (200, "http://open.shop.example/products")
    assert sites.requests[-1]["headers"]["cookie"] == "sid=1"


def test_a_site_that_cannot_be_reached_raises():
    with socket.socket() as closed:
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]
    with camoureq.Session() as s, pytest.raises(camoureq.RequestError, match=f"GET http://127.0.0.1:{port}/"):
        s.get(f"http://127.0.0.1:{port}/")


@pytest.mark.parametrize("url", ["", "shop.example/", "ftp://shop.example/", "http://", "http://[::1/"])
def test_a_url_that_is_not_http_raises(url):
    with camoureq.Session() as s, pytest.raises(camoureq.RequestError, match="not an http or https URL"):
        s.get(url)


def test_a_redirect_to_another_scheme_raises(sites):
    with camoureq.Session(proxy=sites.proxy) as s, pytest.raises(camoureq.RequestError, match="mailto:"):
        s.get("http://open.shop.example/mail")


def test_the_session_is_one_firefox_user_drawn_by_browserforge(sites):
    with camoureq.Session(proxy=sites.proxy, browser="firefox-158.0.1", os="macos", locale="de-DE") as s:
        s.get("http://open.shop.example/products")
    sent = sites.requests[-1]["headers"]
    assert "Macintosh" in s.user_agent and s.user_agent.endswith("rv:158.0) Gecko/20100101 Firefox/158.0")
    assert (sent["user-agent"], sent["accept-language"]) == (s.user_agent, "de-DE,de;q=0.9")


def test_the_session_is_one_chrome_user_drawn_by_browserforge(sites):
    with camoureq.Session(proxy=sites.proxy, browser="chrome", os="macos", locale="de-DE") as s:
        s.get("http://open.shop.example/products")
    sent, major = sites.requests[-1]["headers"], s.browser.removeprefix("chrome-").split(".")[0]
    assert s.user_agent == ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) "
                            f"Chrome/{major}.0.0.0 Safari/537.36")
    assert (sent["user-agent"], sent["accept-language"]) == (s.user_agent, "de-DE,de;q=0.9")
    assert sent["sec-ch-ua-platform"] == '"macOS"' and f'"Google Chrome";v="{major}"' in sent["sec-ch-ua"]


def test_a_session_with_a_solver_is_firefox(sites, solver):
    """CaptchaKraken earns its clearances with Firefox, and a clearance is bound to the browser."""
    for _ in range(10):
        with camoureq.Session(proxy=sites.proxy, solver=solver) as s:
            assert s.browser.startswith("firefox-")
    with pytest.raises(ValueError, match="a session with a solver is Firefox"):
        camoureq.Session(proxy=sites.proxy, solver=solver, browser="chrome")


def test_an_unknown_os_is_refused():
    with pytest.raises(ValueError, match="unknown os 'beos'"):
        camoureq.Session(os="beos")


@pytest.mark.parametrize("vendor", sorted(CHALLENGES))
def test_without_a_solver_a_challenge_comes_back_blocked(sites, vendor):
    with camoureq.Session(proxy=sites.proxy) as s:
        r = s.get(f"http://{host(vendor)}/")
    assert (r.blocked, r.vendor, r.solved) == (True, vendor, False)
    assert r.status_code == CHALLENGES[vendor][0]


@pytest.mark.parametrize("vendor", SOLVABLE)
def test_a_challenge_is_solved_through_the_same_proxy_and_retried(sites, ck, solver, vendor):
    with camoureq.Session(proxy=sites.proxy, solver=solver) as s:
        r = s.get(f"http://{host(vendor)}/")
    assert (r.status_code, r.text, r.blocked, r.solved, r.vendor) == (200, "<h1>Products</h1>", False, True, vendor)
    (entry,) = ck.tasks.values()
    assert entry["task"]["proxy"] == sites.proxy
    assert entry["task"]["websiteURL"] == f"http://{host(vendor)}/"
    retry = sites.requests[-1]["headers"]
    assert retry["user-agent"] == UA
    assert retry["cookie"] == f"{CHALLENGES[vendor][3]}=ok-{vendor}"


def test_the_solver_can_be_given_the_proxy_s_public_address(sites, ck, solver):
    public = "http://user:pass@203.0.113.50:8000"
    with camoureq.Session(proxy=sites.proxy, solver=solver, solver_proxy=public) as s:
        assert s.get(f"http://{host('cloudflare')}/").solved
    (entry,) = ck.tasks.values()
    assert entry["task"]["proxy"] == public


def test_the_task_names_the_versions_a_clearance_can_be_replayed_with(sites, ck, solver):
    with camoureq.Session(proxy=sites.proxy, solver=solver) as s:
        s.get(f"http://{host('cloudflare')}/")
    (entry,) = ck.tasks.values()
    assert entry["task"]["browserVersions"] == list(FIREFOX_VERSIONS)


def test_captchakraken_calls_name_the_client(sites, ck, solver):
    with camoureq.Session(proxy=sites.proxy, solver=solver) as s:
        s.get(f"http://{host('cloudflare')}/")
    assert {c["headers"]["x-ck-client"] for c in ck.calls} == {f"camoureq/{camoureq.__version__}"}


def test_the_result_is_polled_until_ready(sites, ck, solver):
    ck.processing_polls = 2
    with camoureq.Session(proxy=sites.proxy, solver=solver) as s:
        assert s.get(f"http://{host('datadome')}/").solved
    assert [c["path"] for c in ck.calls] == ["/createTask"] + ["/getTaskResult"] * 3


def test_a_task_lost_to_a_restart_is_created_again(sites, ck, solver):
    """The restart hangs up on the waiting call, and the task is gone when it is asked for again."""
    ck.dropped_polls, ck.restarts = 1, 1
    with camoureq.Session(proxy=sites.proxy, solver=solver) as s:
        assert s.get(f"http://{host('cloudflare')}/").solved
    assert [c["path"] for c in ck.calls] == [
        "/createTask", "/getTaskResult", "/getTaskResult", "/createTask", "/getTaskResult"]
    assert ck.calls[0]["body"] == ck.calls[3]["body"]


def test_captchakraken_staying_away_raises_when_the_time_is_up(sites, ck):
    ck.dropped_polls = 10**9
    solver = camoureq.CaptchaKraken("ck_live_test", api_url=ck.url, poll_interval=0.01, timeout=0.2)
    with camoureq.Session(proxy=sites.proxy, solver=solver) as s:
        with pytest.raises(camoureq.RequestError, match="getTaskResult"):
            s.get(f"http://{host('cloudflare')}/")


def test_a_task_lost_twice_raises(sites, ck, solver):
    ck.restarts = 2
    with camoureq.Session(proxy=sites.proxy, solver=solver) as s:
        with pytest.raises(camoureq.CaptchaKrakenError) as e:
            s.get(f"http://{host('cloudflare')}/")
    assert e.value.code == "ERROR_NO_SUCH_CAPCHA_ID"
    assert [c["path"] for c in ck.calls] == ["/createTask", "/getTaskResult"] * 2


def test_a_result_call_is_held_open_by_captchakraken(sites, ck, solver):
    with camoureq.Session(proxy=sites.proxy, solver=solver) as s:
        s.get(f"http://{host('cloudflare')}/")
    (poll,) = [c["body"] for c in ck.calls if c["path"] == "/getTaskResult"]
    assert poll["waitMs"] > 0


def test_a_reused_clearance_the_site_refuses_is_earned_again(sites, ck, solver):
    ck.reuses_a_dead_clearance = True
    with camoureq.Session(proxy=sites.proxy, solver=solver) as s:
        r = s.get(f"http://{host('cloudflare')}/")
    assert (r.status_code, r.solved, r.blocked) == (200, True, False)
    assert [e["task"]["fresh"] for e in ck.tasks.values()] == [False, True]


def test_a_cached_clearance_the_site_refuses_asks_for_a_fresh_one(sites, ck, solver):
    cache = camoureq.ClearanceCache()
    with camoureq.Session(proxy=sites.proxy, solver=solver, cache=cache) as s:
        assert s.get(f"http://{host('cloudflare')}/").solved
        (key,) = cache._entries
        kept = cache._entries[key]
        dead = tuple({**c, "value": "dead"} for c in kept.cookies)
        cache._entries[key] = dataclasses.replace(kept, cookies=dead)
        assert s.get(f"http://{host('cloudflare')}/").solved
    assert [e["task"]["fresh"] for e in ck.tasks.values()] == [False, True]


@pytest.mark.parametrize("vendor", DETECTED_ONLY)
def test_an_unsupported_vendor_is_never_sent_to_the_solver(sites, ck, solver, vendor):
    with camoureq.Session(proxy=sites.proxy, solver=solver) as s:
        r = s.get(f"http://{host(vendor)}/")
    assert (r.blocked, r.vendor) == (True, vendor)
    assert ck.calls == []


@pytest.mark.parametrize("options", [
    {"captchakraken_key": "ck_live_test"}, {"solver": camoureq.CaptchaKraken("ck_live_test")}])
def test_solving_without_a_proxy_is_refused(options):
    with pytest.raises(camoureq.ProxyRequired, match="reachable from the internet") as e:
        camoureq.Session(**options)
    assert "managed mode" in str(e.value) and "https://camoubrowser.com" in str(e.value)


def test_a_key_and_a_proxy_are_enough_to_solve(sites, ck, monkeypatch):
    monkeypatch.setattr("camoureq.solver.API_URL", ck.url)
    with camoureq.Session(proxy=sites.proxy, captchakraken_key="ck_live_test") as s:
        assert s.get(f"http://{host('cloudflare')}/").solved
    assert {c["body"]["clientKey"] for c in ck.calls} == {"ck_live_test"}


def test_a_key_and_a_solver_together_are_refused(sites, solver):
    with pytest.raises(ValueError, match="not both"):
        camoureq.Session(proxy=sites.proxy, solver=solver, captchakraken_key="ck_live_test")


@pytest.mark.parametrize("options", [{}, {"proxy": "http://127.0.0.1:1", "captchakraken_key": "ck_live_test"}])
def test_managed_mode_says_it_is_coming(options):
    with pytest.raises(camoureq.ManagedComingSoon, match="^Coming soon: managed mode handles") as e:
        camoureq.Session(managed=True, **options)
    assert "https://camoubrowser.com" in str(e.value)


def test_a_proxy_captchakraken_cannot_reach_is_explained(sites, ck, solver):
    ck.create_error = "ERROR_PROXY_FORMAT"
    with camoureq.Session(proxy=sites.proxy, solver=solver) as s:
        with pytest.raises(camoureq.CaptchaKrakenError, match="localhost or private-network proxy") as e:
            s.get(f"http://{host('cloudflare')}/")
    assert e.value.code == "ERROR_PROXY_FORMAT"


def test_a_bad_key_raises(sites, ck):
    solver = camoureq.CaptchaKraken(key="ck_live_wrong", api_url=ck.url, poll_interval=0.01)
    with camoureq.Session(proxy=sites.proxy, solver=solver) as s:
        with pytest.raises(camoureq.CaptchaKrakenError, match="ERROR_KEY_DOES_NOT_EXIST"):
            s.get(f"http://{host('cloudflare')}/")


@pytest.mark.parametrize("answer", [None, b"<html>502 Bad Gateway</html>"])
def test_captchakraken_being_down_raises_a_camoureq_error(sites, answer):
    """No answer at all, or a gateway's error page instead of JSON."""
    with socket.create_server(("127.0.0.1", 0)) as api:
        def serve():
            conn, _ = api.accept()
            with conn:
                conn.recv(65536)
                if answer is not None:
                    conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: %d\r\n\r\n%s" % (len(answer), answer))
        threading.Thread(target=serve, daemon=True).start()
        solver = camoureq.CaptchaKraken("ck_live_test", api_url=f"http://127.0.0.1:{api.getsockname()[1]}")
        with camoureq.Session(proxy=sites.proxy, solver=solver) as s:
            with pytest.raises(camoureq.RequestError, match="createTask"):
                s.get(f"http://{host('cloudflare')}/")


def test_an_unsolved_task_leaves_the_response_blocked(sites, ck, solver):
    ck.result_error = "ERROR_CAPTCHA_UNSOLVABLE"
    with camoureq.Session(proxy=sites.proxy, solver=solver) as s:
        r = s.get(f"http://{host('cloudflare')}/")
    assert (r.blocked, r.solved, r.solve_error) == (True, False, "ERROR_CAPTCHA_UNSOLVABLE")


def test_the_session_switches_to_the_version_the_cookie_was_earned_with(sites, ck, solver):
    ck.browser_version = "158.0.1"
    with camoureq.Session(proxy=sites.proxy, solver=solver, browser="firefox-159.0") as s:
        assert s.get(f"http://{host('cloudflare')}/").solved
        assert (s.browser, s.user_agent) == ("firefox-158.0.1", UA)


@pytest.mark.parametrize("version", [f"firefox-{v}" for v in FIREFOX_VERSIONS])
def test_a_session_on_any_version_replays_a_clearance_as_the_solver_s_browser(sites, ck, solver, version):
    with camoureq.Session(proxy=sites.proxy, solver=solver, browser=version) as s:
        assert s.get(f"http://{host('cloudflare')}/").solved
        assert (s.browser, s.user_agent) == ("firefox-159.0", UA)


def test_browser_and_system_are_drawn_as_real_users_have_them(monkeypatch):
    """browserforge's own shares of desktop users, for the two browsers together."""
    browsers = ("chrome", "firefox")
    shares = dict(Generator().trace("client.browser", device="desktop"))
    monkeypatch.setattr(identity, "_generator", Generator(seed=1))
    drawn = Counter()
    for _ in range(1000):
        user = identity.draw(browsers)
        assert {"chrome": "Chrome/", "firefox": "Firefox/"}[user.browser] in user.user_agent
        assert {"windows": "Windows NT", "macos": "Macintosh", "linux": "Linux"}[user.os] in user.user_agent
        drawn[user.browser] += 1
        drawn[user.browser, user.os] += 1
    for browser in browsers:
        assert drawn[browser] / 1000 == pytest.approx(shares[browser] / sum(shares[b] for b in browsers), abs=0.05)
        for os, share in Generator().trace("client.os", browser=browser, device="desktop"):
            assert drawn[browser, os] / drawn[browser] == pytest.approx(share, abs=0.06), (browser, os)


def test_a_session_uses_the_newest_version_enough_visitors_have_on_its_system(monkeypatch):
    monkeypatch.setitem(NEWEST, "firefox", {"windows": "firefox-161.0.1", "macos": "firefox-162.0.2"})
    for os, version in {"windows": "firefox-161.0.1", "macos": "firefox-162.0.2",
                        "linux": "firefox-162.0.2"}.items():  # not known there yet: as on the others
        with camoureq.Session(browser="firefox", os=os) as s:
            assert s.browser == version
            assert s.user_agent.endswith(f"Firefox/{version[8:11]}.0")


def test_a_version_without_a_fingerprint_fails_before_the_cookie_is_replayed(sites, ck, solver):
    ck.browser_version = "171.0"
    with camoureq.Session(proxy=sites.proxy, solver=solver) as s:
        with pytest.raises(camoureq.UnsupportedBrowser, match="firefox-171.0"):
            s.get(f"http://{host('cloudflare')}/")
    assert len(sites.requests) == 1


def test_a_clearance_is_reused_per_site_and_exit_ip(sites, ck, solver):
    cache = camoureq.ClearanceCache()
    with camoureq.Session(proxy=sites.proxy, solver=solver, cache=cache) as s:
        s.get(f"http://{host('cloudflare')}/")
        assert s.exit_ip == EXIT_IP
    assert cache.get(host("cloudflare"), EXIT_IP) is not None
    assert cache.get(host("cloudflare"), "198.51.100.9") is None
    with camoureq.Session(proxy=sites.proxy, solver=solver, cache=cache, exit_ip=EXIT_IP) as s:
        r = s.get(f"http://{host('cloudflare')}/")
    assert (r.status_code, r.blocked) == (200, False)
    assert len(ck.tasks) == 1


def test_a_cookie_the_site_renews_is_kept_over_the_clearance_it_replaced(sites, ck, solver):
    with camoureq.Session(proxy=sites.proxy, solver=solver) as s:
        assert s.get(f"http://{host('cloudflare')}/").solved
        s.get(f"http://{host('cloudflare')}/renew")
        s.get(f"http://{host('cloudflare')}/")
    assert sites.requests[-1]["headers"]["cookie"] == "cf_clearance=ok-cloudflare-renewed"
    assert len(ck.tasks) == 1
