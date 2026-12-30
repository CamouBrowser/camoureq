"""CaptchaKraken's token API: clearance cookies earned through your own proxy."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from ._api import post_json
from ._version import __version__
from .errors import CaptchaKrakenError, RequestError, Unsolved
from .profiles import FIREFOX_VERSIONS

API_URL = "https://api.captchakraken.com"

# The task that earns each vendor's clearance. Vendors missing here are detected, never solved.
TASK_TYPES = {
    "cloudflare": "AntiCloudflareTask",
    "datadome": "DataDomeSliderTask",
    "aws_waf": "AntiAwsWafTask",
    "perimeterx": "AntiPerimeterXTask",
    "imperva": "AntiImpervaTask",
}

# Errors about a task that ran: the request was fine, the site was not won. Every other error is a
# problem with the key, the balance, the proxy or the request, and is raised.
OUTCOME_ERRORS = frozenset({"ERROR_CAPTCHA_UNSOLVABLE", "ERROR_PROXY_BANNED", "ERROR_NO_SLOT_AVAILABLE"})

# How long CaptchaKraken may hold a result call open; it answers the moment the task is done.
WAIT_MS = 15_000


@dataclass(frozen=True)
class Solution:
    cookies: tuple[dict[str, Any], ...]  # cookieList: name, value, domain, path, expires, ...
    user_agent: str
    browser_name: str
    browser_version: str
    exit_ip: str
    short_lived: bool
    # Earned by an earlier task of this account and given again, so the site may already have let go of it.
    reused: bool = False

    @property
    def expires(self) -> float | None:
        """When the first of its cookies expires (Unix time), or None when none says."""
        stamps = [c["expires"] for c in self.cookies if c.get("expires")]
        return min(stamps) if stamps else None


class CaptchaKraken:
    """A CaptchaKraken account. Sign up at https://captchakraken.com/signin?from=camoureq."""

    def __init__(
        self,
        key: str,
        *,
        api_url: str | None = None,
        poll_interval: float = 1.0,
        timeout: float = 180.0,
    ) -> None:
        self.key = key
        self.api_url = (api_url or API_URL).rstrip("/")
        self.poll_interval = poll_interval
        self.timeout = timeout

    def solve(self, vendor: str, url: str, proxy: str, fresh: bool = False) -> Solution:
        """Earn `vendor`'s clearance for `url` through `proxy`, waiting for the result.

        CaptchaKraken may answer with a clearance this account earned a little earlier. `fresh` has it
        solve again: pass it once the site has refused one. The task names the browser versions camoureq
        can replay, so that a clearance earned with another is refused instead of charged.
        """
        task = {"type": TASK_TYPES[vendor], "websiteURL": url, "proxy": proxy, "fresh": fresh,
                "browserVersions": FIREFOX_VERSIONS}
        deadline = time.monotonic() + self.timeout
        task_id = self._call("createTask", {"task": task})["taskId"]
        created_again = False
        while True:
            asked = time.monotonic()
            try:
                result = self._call("getTaskResult", {"taskId": task_id, "waitMs": WAIT_MS})
            except RequestError:
                # Asking again is free, and the task goes on without us: while CaptchaKraken restarts, wait.
                if asked > deadline:
                    raise
                time.sleep(self.poll_interval)
                continue
            except CaptchaKrakenError as e:
                # CaptchaKraken keeps its queue in memory: a restart loses the task, which was not charged.
                if e.code != "ERROR_NO_SUCH_CAPCHA_ID" or created_again or asked > deadline:
                    raise
                task_id, created_again = self._call("createTask", {"task": task})["taskId"], True
                continue
            if result["status"] == "ready":
                return _solution(result["solution"], bool(result.get("reused")))
            if time.monotonic() - asked < self.poll_interval:
                time.sleep(self.poll_interval)  # it did not wait for us
            if time.monotonic() > deadline:
                raise Unsolved("ERROR_TIMEOUT", f"task {task_id} was not ready after {self.timeout:.0f} s")

    def balance(self) -> float:
        """The account's balance in USD."""
        return float(self._call("getBalance", {})["balance"])

    def _call(self, method: str, payload: dict[str, Any]) -> dict[str, Any]:
        body: dict[str, Any]
        _, body = post_json(
            f"{self.api_url}/{method}",
            {"clientKey": self.key, **payload},
            {"X-CK-Client": f"camoureq/{__version__}"},
            timeout=30,
        )
        if body.get("errorId", 0) != 0:
            code, description = body.get("errorCode", "ERROR_UNKNOWN"), body.get("errorDescription", "")
            raise (Unsolved if code in OUTCOME_ERRORS else CaptchaKrakenError)(code, description)
        return body


def _solution(s: dict[str, Any], reused: bool) -> Solution:
    return Solution(
        cookies=tuple(s["cookieList"]),
        user_agent=s["userAgent"],
        browser_name=s["browser"]["name"],
        browser_version=s["browser"]["version"],
        exit_ip=s["exitIp"],
        short_lived=bool(s.get("shortLived")),
        reused=reused,
    )
