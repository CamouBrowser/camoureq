"""The answer to a request, shaped like a `requests` response plus what camoureq saw in it."""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator, Mapping
from typing import Any

from .errors import CamoureqError


class Headers(Mapping[str, str]):
    """Response headers in the order received, looked up without regard to case. A name sent more than
    once reads as its values joined by ", ", as in `requests`; `get_list` gives them apart."""

    def __init__(self, items: Mapping[str, str] | Iterable[tuple[str, str]] = ()) -> None:
        self._items = list(items.items() if isinstance(items, Mapping) else items)

    def __getitem__(self, name: str) -> str:
        values = self.get_list(name)
        if not values:
            raise KeyError(name)
        return ", ".join(values)

    def get_list(self, name: str) -> list[str]:
        name = name.lower()
        return [v for k, v in self._items if k.lower() == name]

    def multi_items(self) -> list[tuple[str, str]]:
        return list(self._items)

    def __iter__(self) -> Iterator[str]:
        seen: dict[str, None] = {}
        for k, _ in self._items:
            seen.setdefault(k.lower())
        return iter(seen)

    def __len__(self) -> int:
        return len({k.lower() for k, _ in self._items})

    def __repr__(self) -> str:
        return f"Headers({self._items!r})"


class HTTPError(CamoureqError):
    def __init__(self, response: Response) -> None:
        super().__init__(f"{response.status_code} for {response.url}")
        self.response = response


class Response:
    def __init__(
        self,
        *,
        url: str,
        status_code: int,
        headers: Mapping[str, str] | Iterable[tuple[str, str]],
        content: bytes,
        vendor: str | None = None,
        blocked: bool = False,
        solved: bool = False,
        solve_error: str | None = None,
        encoding: str | None = None,
        protocol: str | None = None,
        http3_unavailable: str | None = None,
    ) -> None:
        self.url = url
        self.status_code = status_code
        self.headers = Headers(headers)
        self.content = content
        # The anti-bot vendor that answered instead of the site, or that had to be solved first.
        self.vendor = vendor
        # True when the site's content is not in this response: a challenge or block page is.
        self.blocked = blocked
        # True when a challenge was solved on the way to this response.
        self.solved = solved
        # Why a solve that was attempted failed: a CaptchaKraken error code.
        self.solve_error = solve_error
        # "h1", "h2" or "h3": what this response came over.
        self.protocol = protocol
        # Why HTTP/3 was not used though the site offers it: the proxy cannot carry it.
        self.http3_unavailable = http3_unavailable
        self.encoding = encoding or _charset(self.headers.get("content-type", "")) or "utf-8"

    @property
    def ok(self) -> bool:
        return self.status_code < 400

    @property
    def text(self) -> str:
        return self.content.decode(self.encoding, errors="replace")

    def json(self) -> Any:
        return json.loads(self.content)

    def raise_for_status(self) -> None:
        if not self.ok:
            raise HTTPError(self)

    def __repr__(self) -> str:
        extra = f" blocked by {self.vendor}" if self.blocked else ""
        return f"<Response [{self.status_code}]{extra}>"


def _charset(content_type: str) -> str | None:
    for part in content_type.split(";")[1:]:
        name, _, value = part.strip().partition("=")
        if name.lower() == "charset" and value:
            return value.strip('"')
    return None
