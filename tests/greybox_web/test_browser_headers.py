"""Response headers handed back to Chromium (no browser needed)."""
from __future__ import annotations

from src.greybox_web.tools.browser import fulfill_headers


def test_repeated_headers_are_comma_joined_never_newline_joined():
    # Next.js sends X-Nextjs-Prerender twice; a newline in its value made Chromium
    # drop the whole response and the page never loaded
    out = fulfill_headers([("Content-Type", "text/html"), ("X-Nextjs-Prerender", "1"),
                           ("X-Nextjs-Prerender", "1"), ("Vary", "rsc"),
                           ("vary", "accept")])
    assert out == {"Content-Type": "text/html", "X-Nextjs-Prerender": "1, 1",
                   "Vary": "rsc, accept"}
    assert not any("\n" in v for v in out.values())


def test_set_cookie_stays_newline_joined():
    out = fulfill_headers([("Set-Cookie", "a=1; Path=/"), ("set-cookie", "b=2")])
    assert out == {"Set-Cookie": "a=1; Path=/\nb=2"}
