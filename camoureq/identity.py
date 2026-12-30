"""Who a session says it is, drawn with browserforge: a browser on an operating system, and the headers that
say so.

The browser and the system are drawn as often as real desktop users have them. The version is not: it is
the newest one that enough real visitors were seen on (profiles.newest). The user agent always names the
version of the session's handshake, which is the same on every desktop system.
"""

from __future__ import annotations

import re
import threading
from collections.abc import Collection
from dataclasses import dataclass, replace

from browserforge import Generator

OSES = ("windows", "macos", "linux")
# Chrome names its system in a header of its own, beside the user agent.
PLATFORMS = {"windows": '"Windows"', "macos": '"macOS"', "linux": '"Linux"'}
# Where each user agent has its version. The rest of it does not change from one version to the next.
_VERSION = {"chrome": re.compile(r"(Chrome/)\d+\.0\b"), "firefox": re.compile(r"(rv:|Firefox/)\d+\.0\b")}
_generator: Generator | None = None
_lock = threading.Lock()


@dataclass(frozen=True)
class Identity:
    browser: str
    os: str
    user_agent: str
    accept_language: str

    @property
    def headers(self) -> dict[str, str]:
        """The values of the headers that say who the user is."""
        out = {"user-agent": self.user_agent, "accept-language": self.accept_language}
        if self.browser == "chrome":
            out["sec-ch-ua-platform"] = PLATFORMS[self.os]
        return out

    def at_version(self, major: int) -> Identity:
        """The same user at another version of the browser, the only part of the user agent it changes."""
        user_agent, n = _VERSION[self.browser].subn(lambda m: f"{m.group(1)}{major}.0", self.user_agent)
        if n != (1 if self.browser == "chrome" else 2):
            raise ValueError(f"not a {self.browser} user agent: {self.user_agent!r}")
        return replace(self, user_agent=user_agent)


def draw(browsers: Collection[str], os: str | None = None, locale: str = "en-US") -> Identity:
    """A desktop user of one of `browsers` on `os` (any of OSES, drawn when None) reading `locale` first."""
    global _generator
    if os is not None and os not in OSES:
        raise ValueError(f"unknown os {os!r}; camoureq's browsers run on {', '.join(OSES)}")
    with _lock:
        if _generator is None:
            _generator = Generator()
        user = _generator.generate(browser=tuple(browsers), device="desktop", os=os or OSES)
    if user.browser is None or user.os is None or user.user_agent is None:
        raise ValueError(f"browserforge drew a user without a browser, system or user agent: {user}")
    # The default list of both browsers for a regional locale: the locale, then its language with q=0.9
    # (Firefox: rust_prepare_accept_languages).
    base = locale.split("-", 1)[0]
    languages = locale if base == locale else f"{locale},{base};q=0.9"
    return Identity(user.browser, user.os, user.user_agent, languages)
