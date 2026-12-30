"""Which anti-bot vendor answered a response instead of the site, read from that vendor's own signature.

Each rule looks only at what the vendor itself puts in a response (its headers, its challenge page's
markers), so an ordinary page that merely loads a vendor's script is not called blocked. Most rules
also need a refusing status, because the same scripts appear on pages that loaded.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, replace

from .solver import TASK_TYPES

# A challenge page puts its markers near the top; the rest of a large page is never read.
SCAN_BYTES = 64 << 10
# Akamai's denial page writes "Reference #" with HTML entities.
_AKAMAI_REFERENCE = re.compile(r"reference(?:\s|&#32;)*(?:#|&#35;)\s*\d")
# The cookies of Akamai's bot manager.
_AKAMAI_COOKIE = re.compile(r"\b(?:_abck|bm_s|bm_ss|bm_sz|ak_bmsc)=")
# Interstitials that answer 200 are a few kilobytes of script; a real page that loads the same script is not.
INTERSTITIAL_BYTES = 8 << 10


@dataclass(frozen=True)
class Challenge:
    vendor: str
    # False for an outright block (no challenge is offered) and for vendors camoureq only detects.
    solvable: bool


def detect(status: int, headers: Mapping[str, str | None], body: bytes) -> Challenge | None:
    raw = body[:SCAN_BYTES].decode("latin-1")
    refused = status >= 400
    h = {k.lower(): v or "" for k, v in headers.items()}
    page = _Page(status, h, raw.lower(), refused, refused or len(body) < INTERSTITIAL_BYTES)
    # Cloudflare's CDN also carries other vendors' challenge pages and adds its own script to them, so its
    # header decides first and its page markers last.
    for rule in (_cloudflare_header, _datadome, _perimeterx, _akamai, _imperva, _aws_waf, _kasada, _cloudflare_page):
        found = rule(page)
        if found is not None:
            return replace(found, solvable=found.solvable and found.vendor in TASK_TYPES)
    return None


# Each rule says whether the vendor offers a challenge or blocks outright. Whether CaptchaKraken can solve
# that vendor's challenge is TASK_TYPES' to say, so a new one is an entry there.
@dataclass(frozen=True)
class _Page:
    status: int
    h: dict[str, str]
    text: str  # lower-cased: markers match whatever their case
    refused: bool
    bare: bool  # refused, or too small to be anything but an interstitial


def _cloudflare_header(p: _Page) -> Challenge | None:
    return Challenge("cloudflare", True) if p.h.get("cf-mitigated") == "challenge" else None


def _cloudflare_page(p: _Page) -> Challenge | None:
    if "cloudflare" not in p.h.get("server", "").lower() or not p.refused:
        return None
    if "sorry, you have been blocked" in p.text or "error code: 1020" in p.text:
        return Challenge("cloudflare", False)
    if "challenge-platform" in p.text or "just a moment" in p.text:
        return Challenge("cloudflare", True)
    return None


def _datadome(p: _Page) -> Challenge | None:
    if not p.refused or not ("x-datadome" in p.h or "x-dd-b" in p.h or "captcha-delivery.com" in p.text):
        return None
    # The page's `dd` object says what it is: t=bv bans the visitor outright, t=fe offers a captcha.
    return Challenge("datadome", "'t':'bv'" not in p.text)


def _perimeterx(p: _Page) -> Challenge | None:
    if p.refused and ("px-captcha" in p.text or "_pxappid" in p.text):
        return Challenge("perimeterx", True)
    return None


def _akamai(p: _Page) -> Challenge | None:
    if p.bare and ("sec-if-cpt" in p.text or "bm-verify" in p.text):
        return Challenge("akamai", True)
    # Akamai names itself as the server only in answers its edge wrote, and a site can restyle its denial
    # page: a 403 of its own that sets the bot manager's cookies is a denial whatever the page says.
    if p.refused and "akamaighost" in p.h.get("server", "").lower() and (
            _AKAMAI_REFERENCE.search(p.text)
            or (p.status == 403 and _AKAMAI_COOKIE.search(p.h.get("set-cookie", "")))):
        return Challenge("akamai", False)
    return None


def _imperva(p: _Page) -> Challenge | None:
    # Imperva serves its challenge with a 200 too: an almost empty page that loads _Incapsula_Resource.
    if p.bare and ("_incapsula_resource" in p.text or "incapsula incident id" in p.text):
        return Challenge("imperva", "_incapsula_resource" in p.text)
    if p.refused and "x-iinfo" in p.h:
        return Challenge("imperva", False)
    return None


def _aws_waf(p: _Page) -> Challenge | None:
    action = p.h.get("x-amzn-waf-action", "").lower()
    if action in ("captcha", "challenge") or (p.status in (202, 405) and "awswaf" in p.text):
        return Challenge("aws_waf", True)
    return None


def _kasada(p: _Page) -> Challenge | None:
    # Kasada answers with a 429 and a proof-of-work script.
    if p.status == 429 and (any(k.startswith("x-kpsdk-") for k in p.h) or "ips.js" in p.text):
        return Challenge("kasada", True)
    return None
