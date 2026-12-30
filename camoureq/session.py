"""Session: HTTP requests with Firefox's network fingerprint that can solve the anti-bot challenges they meet."""

from __future__ import annotations

import json as jsonlib
from dataclasses import replace
from typing import Any
from urllib.parse import urlencode, urljoin, urlsplit

from ._transport import client
from .cache import ClearanceCache
from .cookies import Cookies
from .detect import detect
from .errors import ManagedComingSoon, ProxyRequired, RequestError, Unsolved, UnsupportedBrowser
from .identity import Identity, draw
from .profiles import BROWSERS, NEWEST, Profile, newest, profile
from .response import Response
from .solver import CaptchaKraken, Solution

MAX_REDIRECTS = 30
REDIRECTS = (301, 302, 303, 307, 308)
# What a response says when HTTP/3 was offered but the proxy could not carry it.
NO_UDP_PROXY = "an HTTP proxy cannot carry QUIC (UDP), so this went over TCP; use a SOCKS5 proxy for HTTP/3"


class Session:
    """Like `requests.Session`, one per thread.

    `proxy` is a proxy URL. With a `captchakraken_key` as well, a challenge it can solve is
    solved through that same proxy and the request is sent again once with the clearance (not open to new
    accounts yet). Without one, the challenge page comes back with `blocked=True`. `solver`, a
    `CaptchaKraken`, takes the place of the key to set its options.

    `managed` is for the mode that brings its own proxies and solving; it has not launched, and
    asking for it raises `ManagedComingSoon`.

    `solver_proxy` is the same proxy as the solver reaches it from the internet, for a proxy this
    machine reaches by another address (a private one). The exit must be the same.

    Clearances are kept in `cache` per (site, exit IP). Give a sticky proxy's `exit_ip`, when you know
    it, to use the clearances another session earned through that address.

    The session is one Chrome or Firefox user. `browser` ("chrome", "firefox" or one of `BROWSERS`) and
    `os` ("windows", "macos" or "linux") are drawn as real users have them when not given, and the
    version is the newest one enough of them use. With a solver the browser is Firefox, which
    CaptchaKraken earns its clearances with. `locale` is the language the user reads first. A site that
    offers HTTP/3 in Alt-Svc gets it from the next request on, as from the browser, with no proxy or a
    SOCKS5 one.
    """

    def __init__(
        self,
        proxy: str | None = None,
        solver: CaptchaKraken | None = None,
        *,
        captchakraken_key: str | None = None,
        managed: bool = False,
        solver_proxy: str | None = None,
        browser: str | None = None,
        os: str | None = None,
        locale: str = "en-US",
        cache: ClearanceCache | None = None,
        exit_ip: str | None = None,
        timeout: float = 30.0,
        verify: bool = True,
    ) -> None:
        if managed:
            raise ManagedComingSoon()
        if captchakraken_key is not None:
            if solver is not None:
                raise ValueError("pass captchakraken_key or solver, not both: a solver already has its key")
            solver = CaptchaKraken(captchakraken_key)
        if solver is not None and proxy is None:
            raise ProxyRequired()
        self._proxy = proxy
        self._solver_proxy = solver_proxy
        self._solver = solver
        self._cache = cache if cache is not None else ClearanceCache()
        self._timeout = timeout
        self._verify = verify
        self._exit_ip = exit_ip
        exact = browser if browser is not None and browser not in NEWEST else None
        if exact is not None and exact not in BROWSERS:
            raise UnsupportedBrowser(exact, BROWSERS)
        family = browser.split("-")[0] if browser is not None else None
        if solver is not None and family not in (None, "firefox"):
            raise ValueError("a session with a solver is Firefox: CaptchaKraken's clearances are earned with it")
        browsers = (family,) if family else ("firefox",) if solver is not None else tuple(NEWEST)
        drawn = draw(browsers, os, locale)
        self._profile = profile(exact or newest(drawn.browser, drawn.os))
        self._identity: Identity = drawn.at_version(self._profile.major)
        self._cookies = Cookies()
        self._applied: dict[str, Solution] = {}  # the clearance whose cookies were last set, per site
        self._http: client.Session | None = None
        self._http_proxy: str | None = None

    @property
    def browser(self) -> str:
        """The browser version whose handshake this session sends, one of `BROWSERS`."""
        return self._profile.name

    @property
    def user_agent(self) -> str:
        """The user agent this session sends: drawn for it, or the one a clearance was earned with."""
        return self._identity.user_agent

    @property
    def exit_ip(self) -> str | None:
        """The proxy's exit address, as given or as the last solve reported it."""
        return self._exit_ip

    @property
    def cookies(self) -> Cookies:
        return self._cookies

    def get(self, url: str, **kwargs: Any) -> Response:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> Response:
        return self.request("POST", url, **kwargs)

    def request(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        data: bytes | str | dict[str, Any] | None = None,
        json: Any = None,
        allow_redirects: bool = True,
    ) -> Response:
        method = method.upper()
        _check_url(url)
        if params:
            url += ("&" if urlsplit(url).query else "?") + urlencode(params, doseq=True)
        headers, body = _body(dict(headers or {}), data, json)

        site = urlsplit(url).hostname or ""
        exit_ip = self.exit_ip
        cached = self._cache.get(site, exit_ip) if exit_ip is not None else None
        if cached is not None:
            self._apply(site, cached)
        first = self._send(method, url, headers, body, allow_redirects)
        challenge = detect(first.status_code, first.headers, first.content)
        if challenge is None:
            return first
        first.vendor, first.blocked = challenge.vendor, True
        if self._solver is None or not challenge.solvable:
            return first
        # A clearance the site has just refused must not be the answer again.
        fresh = cached is not None
        response = first
        while True:
            try:
                solution = self._solver.solve(challenge.vendor, url, self._solver_proxy_url(), fresh)
            except Unsolved as e:
                response.solve_error = e.code
                return response
            self._apply(site, solution)
            response = self._send(method, url, headers, body, allow_redirects)
            response.vendor = challenge.vendor
            if detect(response.status_code, response.headers, response.content) is None:
                response.solved = True
                self._cache.put(site, solution)
                return response
            response.blocked = True
            self._cache.drop(site, solution.exit_ip)
            if not solution.reused:
                return response
            fresh = True

    def close(self) -> None:
        if self._http is not None:
            self._http.close()
            self._http = None

    def __enter__(self) -> Session:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _apply(self, site: str, solution: Solution) -> None:
        """Replay a clearance as it was earned: same browser version, user agent and exit. Its cookies are
        set once, because the site may since have replaced them with newer ones."""
        earned_with = f"{solution.browser_name}-{solution.browser_version}"
        if solution.browser_name != "firefox":
            raise UnsupportedBrowser(earned_with, BROWSERS)
        if earned_with != self._profile.name:
            self._switch(profile(earned_with))
        self._identity = replace(self._identity, user_agent=solution.user_agent)
        self._exit_ip = solution.exit_ip
        if self._applied.get(site) is solution:
            return
        self._applied[site] = solution
        for c in solution.cookies:
            self._cookies.set(c["name"], c["value"], domain=c.get("domain", ""), path=c.get("path", "/"),
                              expires=c.get("expires") or None)

    def _switch(self, new: Profile) -> None:
        """Send another version's handshake from the next request on, on new connections."""
        if self._http is not None:
            self._http.close()
            self._http = None
        self._profile = new
        self._identity = self._identity.at_version(new.major)

    def _transport(self) -> client.Session:
        proxy = self._proxy_url()
        if self._http is None or proxy != self._http_proxy:
            if self._http is not None:
                self._http.close()
            self._http = client.Session(
                preset=self._profile.preset,
                proxy=proxy,
                verify=self._verify,
                allow_redirects=False,  # followed here, so each hop carries this session's cookies
                # The browsers send a GREASE ECH extension when they look names up without HTTPS, as they
                # did for the captures; a real ECH lookup would also query a public resolver directly.
                disable_ech=True,
                without_cookie_jar=True,
                without_conditional_cache=True,
            )
            self._http_proxy = proxy
        return self._http

    def _proxy_url(self) -> str | None:
        return self._proxy

    def _solver_proxy_url(self) -> str:
        proxy = self._solver_proxy or self._proxy
        if proxy is None:
            raise ProxyRequired()
        if proxy.startswith("socks5h://"):
            return "socks5://" + proxy[len("socks5h://"):]  # the token API's name for the same proxy
        return proxy

    def _send(self, method: str, url: str, headers: dict[str, str], body: bytes | None, redirects: bool) -> Response:
        for _ in range(MAX_REDIRECTS + 1):
            _check_url(url)
            try:
                r = self._transport().request(
                    method, url, data=body, exact_headers=self._headers(url, headers), timeout=self._timeout,
                )
            except client.HTTPCloakError as e:
                raise RequestError(f"{method} {url}: {e}") from e
            received = _received(r.headers, r.header_order, r.header_casing)
            self._cookies.extract(url, received)
            location = next((v for k, v in received if k.lower() == "location"), None)
            if not redirects or r.status_code not in REDIRECTS or location is None:
                return Response(url=url, status_code=r.status_code, headers=received, content=r.content,
                                protocol=r.protocol, http3_unavailable=self._http3_unavailable(r.protocol, received))
            try:
                url = urljoin(url, location)
            except ValueError as e:
                raise RequestError(f"{url} redirected to {location!r}: {e}") from e
            if (r.status_code == 303 and method != "HEAD") or (r.status_code in (301, 302) and method == "POST"):
                method, body = "GET", None
                headers = {k: v for k, v in headers.items() if k.lower() != "content-type"}
        raise RequestError(f"more than {MAX_REDIRECTS} redirects, the last to {url}")

    def _headers(self, url: str, extra: dict[str, str]) -> list[tuple[str, str]]:
        """A top-level navigation's headers in the browser's order, as this session's user, with the
        caller's headers in place of those of the same name and the rest after them."""
        own = self._identity.headers
        given = {k.lower(): v for k, v in extra.items()}
        cookie = self._cookies.header(url)
        out: list[tuple[str, str]] = []
        for name, value in self._profile.headers:
            if name == "cookie":
                if cookie is not None:
                    out.append(("cookie", given.pop("cookie", cookie)))
                continue
            out.append((name, given.pop(name, own.get(name, value))))
        out.extend(given.items())
        return out

    def _http3_unavailable(self, protocol: str, received: list[tuple[str, str]]) -> str | None:
        offered = any(k.lower() == "alt-svc" and "h3=" in v for k, v in received)
        through_http_proxy = (self._http_proxy or "").startswith(("http://", "https://"))
        return NO_UDP_PROXY if offered and protocol != "h3" and through_http_proxy else None


def _check_url(url: str) -> None:
    try:
        parts = urlsplit(url)
        valid = parts.scheme in ("http", "https") and parts.hostname
    except ValueError:
        valid = False
    if not valid:
        raise RequestError(f"not an http or https URL: {url!r}")


def _received(headers: dict[str, list[str]], order: list[str], casing: list[str]) -> list[tuple[str, str]]:
    """The response headers as (name, value), in the order the server sent them and, over HTTP/1.1, as
    it spelled them, when the transport recorded that."""
    names = casing or order
    if not names:
        return [(k, v) for k, values in headers.items() for v in values]
    pending = {k.lower(): list(v) for k, v in headers.items()}
    out = [(name, pending[name.lower()].pop(0)) for name in names if pending.get(name.lower())]
    return out + [(k, v) for k, values in pending.items() for v in values]


def _body(headers: dict[str, str], data: Any, json: Any) -> tuple[dict[str, str], bytes | None]:
    names = {k.lower() for k in headers}
    if json is not None:
        if "content-type" not in names:
            headers["content-type"] = "application/json"
        return headers, jsonlib.dumps(json).encode()
    if isinstance(data, dict):
        if "content-type" not in names:
            headers["content-type"] = "application/x-www-form-urlencoded"
        return headers, urlencode(data, doseq=True).encode()
    if isinstance(data, str):
        return headers, data.encode()
    return headers, data
