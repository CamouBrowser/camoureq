"""JSON calls to CaptchaKraken's API.

This is an API client, not browser traffic, so it uses the standard library rather than the
fingerprinted transport.
"""

from __future__ import annotations

import http.client
import json
import urllib.error
import urllib.request
from typing import Any

from .errors import RequestError


def post_json(url: str, payload: dict[str, Any], headers: dict[str, str], timeout: float) -> tuple[int, Any]:
    """POST `payload` as JSON; the status and the decoded JSON answer, for an error status too. No
    answer, or one that is not JSON, raises RequestError."""
    request = urllib.request.Request(
        url, data=json.dumps(payload).encode(), method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json", **headers},
    )
    try:
        try:
            with urllib.request.urlopen(request, timeout=timeout) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read())
    except (OSError, http.client.HTTPException, ValueError) as e:
        raise RequestError(f"POST {url}: {e}") from e
