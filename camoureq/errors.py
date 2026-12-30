"""Every exception camoureq raises derives from CamoureqError."""

from __future__ import annotations

WAITLIST = "https://camoubrowser.com"
PROXY_REACHABILITY = (
    "CaptchaKraken has no proxies of its own and solves through yours, so the proxy must be reachable "
    "from the internet: a localhost or private-network proxy will not work."
)


class CamoureqError(Exception):
    """Base class."""


class RequestError(CamoureqError):
    """The request did not get an answer: the site or the proxy could not be reached, the connection
    failed or timed out, or it was redirected too many times."""


class UnsupportedBrowser(CamoureqError):
    """A browser version camoureq has no fingerprint for was asked for, or a solution was earned with one."""

    def __init__(self, browser: str, supported: tuple[str, ...]) -> None:
        super().__init__(
            f"no fingerprint for {browser}; this camoureq has {', '.join(supported)}. "
            "A cookie replayed with another browser's handshake is refused, so upgrade camoureq."
        )
        self.browser = browser


class ProxyRequired(CamoureqError):
    """A CaptchaKraken key or solver was given without a proxy."""

    def __init__(self) -> None:
        super().__init__(
            f"solving challenges needs a proxy: pass proxy= as well. {PROXY_REACHABILITY} Our own proxies are "
            f"coming with managed mode. Join the waitlist for a little gift: {WAITLIST}"
        )


class ManagedComingSoon(CamoureqError):
    """Managed mode was asked for, and it has not launched yet."""

    def __init__(self) -> None:
        super().__init__(
            "Coming soon: managed mode handles the captcha token and the proxy for you. It launches with "
            f"CamouBrowser Pro. Join the waitlist for a little gift: {WAITLIST}"
        )


class CaptchaKrakenError(CamoureqError):
    """CaptchaKraken refused the task: a problem with the key, the balance, the proxy or the request."""

    def __init__(self, code: str, description: str) -> None:
        message = f"{code}: {description}"
        if code in ("ERROR_PROXY_FORMAT", "ERROR_PROXY_CONNECT_REFUSED"):
            message += f". {PROXY_REACHABILITY}"
        super().__init__(message)
        self.code = code
        self.description = description


class Unsolved(CaptchaKrakenError):
    """The task ran and failed (unsolvable, proxy banned, no worker free). The response stays blocked."""
