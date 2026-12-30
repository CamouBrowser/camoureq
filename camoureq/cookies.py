"""The session's cookie jar: the standard library's, with the calls camoureq and `requests` users make."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from email.message import Message
from http.cookiejar import Cookie, CookieJar, DefaultCookiePolicy
from urllib.parse import urlsplit
from urllib.request import Request


class _Policy(DefaultCookiePolicy):
    """The standard policy, except that a cookie set for a host without a dot (localhost) is sent to
    it. The standard one matches such a host as "<host>.local", which no cookie names."""

    def return_ok_domain(self, cookie: Cookie, request: Request) -> bool:
        return _dotless_match(cookie.domain, request) or super().return_ok_domain(cookie, request)

    def domain_return_ok(self, domain: str, request: Request) -> bool:
        return _dotless_match(domain, request) or super().domain_return_ok(domain, request)


def _dotless_match(domain: str, request: Request) -> bool:
    host = urlsplit(request.get_full_url()).hostname or ""
    return "." not in host and domain.lstrip(".") == host


class Cookies:
    """Cookies set by the sites a session visits, and by the clearances it replays."""

    def __init__(self) -> None:
        self.jar = CookieJar(_Policy())

    def set(self, name: str, value: str, domain: str = "", path: str = "/", expires: float | None = None) -> None:
        """Set a cookie, as a site would. A domain sends it to that host and its subdomains."""
        self.jar.set_cookie(Cookie(
            version=0, name=name, value=value, port=None, port_specified=False,
            domain=domain, domain_specified=bool(domain), domain_initial_dot=domain.startswith("."),
            path=path, path_specified=True, secure=False,
            expires=int(expires) if expires else None, discard=expires is None,
            comment=None, comment_url=None, rest={},
        ))

    def get(self, name: str, default: str | None = None, domain: str | None = None) -> str | None:
        for c in self.jar:
            if c.name == name and (domain is None or c.domain.lstrip(".") == domain.lstrip(".")):
                return c.value
        return default

    def clear(self) -> None:
        self.jar.clear()

    def __iter__(self) -> Iterator[Cookie]:
        return iter(self.jar)

    def __len__(self) -> int:
        return len(self.jar)

    def header(self, url: str) -> str | None:
        """The Cookie header a request to `url` carries, or None when no cookie applies."""
        request = Request(url)
        self.jar.add_cookie_header(request)
        return request.get_header("Cookie")

    def extract(self, url: str, headers: Iterable[tuple[str, str]]) -> None:
        """Store what a response from `url` set."""
        self.jar.extract_cookies(_Received(headers), Request(url))  # type: ignore[arg-type]


class _Received:
    """What CookieJar.extract_cookies reads from a response: its headers, as a Message."""

    def __init__(self, headers: Iterable[tuple[str, str]]) -> None:
        self._message = Message()
        for name, value in headers:
            self._message[name] = value

    def info(self) -> Message:
        return self._message
