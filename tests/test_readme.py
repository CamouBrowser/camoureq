"""Every Python snippet in the README, run as written against the local stand-ins.

Only the addresses change: the README's proxy and site become the local proxy and a site behind a
Cloudflare challenge, and CaptchaKraken's API becomes the fake.
"""

import contextlib
import io
import re
from pathlib import Path

import pytest

README = (Path(__file__).parent.parent / "README.md").read_text()
SNIPPETS = re.findall(r"```python\n(.*?)```", README, re.S)
# What each snippet prints, in README order.
PRINTS = [
    "403 True cloudflare",
    "200 True cloudflare",
]


def test_every_snippet_is_checked():
    assert len(SNIPPETS) == len(PRINTS)


@pytest.mark.parametrize("index", range(len(PRINTS)))
def test_snippet(index, sites, ck, monkeypatch):
    monkeypatch.setattr("camoureq.solver.API_URL", ck.url)
    code = (SNIPPETS[index]
            .replace("http://user:pass@proxy.example:8000", sites.proxy)
            .replace("https://www.example.com/", "http://cloudflare.shop.example/")
            .replace("ck_live_your_key", "ck_live_test"))
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        exec(compile(code, f"README snippet {index + 1}", "exec"), {})
    assert out.getvalue().strip() == PRINTS[index]
