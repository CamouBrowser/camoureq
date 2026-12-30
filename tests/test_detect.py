import pytest
from servers import CHALLENGES

from camoureq import detect


@pytest.mark.parametrize("vendor", sorted(CHALLENGES))
def test_each_vendor_page_is_recognised(vendor):
    status, headers, page, _ = CHALLENGES[vendor]
    found = detect(status, headers, page.encode())
    assert found is not None and found.vendor == vendor
    assert found.solvable == (vendor not in ("akamai", "kasada"))


CLOUDFLARE_SCRIPT = "<script src='/cdn-cgi/challenge-platform/scripts/jsd/main.js'></script>"


@pytest.mark.parametrize("vendor", sorted(CHALLENGES))
def test_a_vendor_page_served_through_cloudflare_is_still_that_vendor_s(vendor):
    status, headers, page, _ = CHALLENGES[vendor]
    found = detect(status, {**headers, "server": headers.get("server", "cloudflare")},
                   (page + CLOUDFLARE_SCRIPT).encode())
    assert found.vendor == vendor


def test_cloudflare_s_own_challenge_header_outranks_every_other_marker():
    page = CHALLENGES["perimeterx"][2] + CLOUDFLARE_SCRIPT
    headers = {"server": "cloudflare", "cf-mitigated": "challenge", "x-datadome": "protected"}
    assert detect(403, headers, page.encode()).vendor == "cloudflare"


RESTYLED = "<html><head><title>Error Page | Shop</title></head><body>Something went wrong</body></html>"


def test_akamai_s_denial_in_the_site_s_own_style_is_recognised():
    headers = {"server": "AkamaiGHost", "set-cookie": "bm_s=YAAQ; Path=/, bm_sz=1A2B; Path=/"}
    found = detect(403, headers, RESTYLED.encode())
    assert (found.vendor, found.solvable) == ("akamai", False)


@pytest.mark.parametrize("status, headers", [
    (403, {"server": "nginx", "set-cookie": "_abck=1A2B; Path=/"}),  # the site's own refusal, behind Akamai
    (403, {"server": "AkamaiGHost", "set-cookie": "sid=1; Path=/"}),  # no bot manager
    (404, {"server": "AkamaiGHost", "set-cookie": "_abck=1A2B; Path=/"}),
    (200, {"server": "AkamaiGHost", "set-cookie": "_abck=1A2B; Path=/"}),
])
def test_an_answer_that_is_not_akamai_s_denial_is_not_blocked(status, headers):
    assert detect(status, headers, RESTYLED.encode()) is None


@pytest.mark.parametrize("status, headers, page", [
    (403, {"server": "cloudflare"}, "<h1>Sorry, you have been blocked</h1>"),
    (403, {"x-datadome": "protected"}, "<script>var dd={'rt':'c','t':'bv','host':'geo.captcha-delivery.com'}"),
])
def test_an_outright_block_is_not_offered_to_the_solver(status, headers, page):
    assert detect(status, headers, page.encode()).solvable is False


@pytest.mark.parametrize("headers, page", [
    ({"server": "cloudflare"}, "<script src='/cdn-cgi/challenge-platform/scripts/jsd/main.js'></script>"),
    ({}, "<script src='https://ct.captcha-delivery.com/tags.js'></script>"),
    ({}, "<script>window._pxAppId='PXq2a3b4c5';</script>"),
    ({}, "<script src='/_Incapsula_Resource?SWJIYLWA=719d'></script>" + "<p>catalogue</p>" * 1000),
])
def test_a_page_that_loaded_with_a_vendor_script_is_not_blocked(headers, page):
    assert detect(200, headers, page.encode()) is None
