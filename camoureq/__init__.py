"""HTTP requests with Chrome's and Firefox's network fingerprints that can solve the anti-bot challenges they meet."""

from ._version import __version__
from .cache import ClearanceCache
from .detect import Challenge, detect
from .errors import (
    CamoureqError,
    CaptchaKrakenError,
    ManagedComingSoon,
    ProxyRequired,
    RequestError,
    Unsolved,
    UnsupportedBrowser,
)
from .profiles import BROWSERS
from .response import HTTPError, Response
from .session import Session
from .solver import CaptchaKraken

__all__ = [
    "BROWSERS",
    "CamoureqError",
    "CaptchaKraken",
    "CaptchaKrakenError",
    "Challenge",
    "ClearanceCache",
    "HTTPError",
    "ManagedComingSoon",
    "ProxyRequired",
    "RequestError",
    "Response",
    "Session",
    "Unsolved",
    "UnsupportedBrowser",
    "__version__",
    "detect",
]
