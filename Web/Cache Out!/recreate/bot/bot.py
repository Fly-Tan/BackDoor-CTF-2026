"""Optional Playwright admin bot for Cache Out! recreation.

The in-app thread bot is enabled by default. To use a real WebKit/Chromium
bot instead, set BOT_ENABLED=0 on the app and run a watcher that calls:

    python bot.py <review-id>

It opens the review with an admin cookie, exactly as the writeup describes.
"""
import sys
from playwright.sync_api import sync_playwright

BASE = "http://varnish"
RID = sys.argv[1] if len(sys.argv) > 1 else ""

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    ctx = browser.new_context()
    ctx.add_cookies([{"name": "session", "value": "bot-admin",
                      "url": BASE, "httpOnly": True, "sameSite": "Lax"}])
    page = ctx.new_page()
    try:
        page.goto(f"{BASE}/admin/review/{RID}", wait_until="domcontentloaded", timeout=15000)
        page.wait_for_timeout(1500)
    finally:
        browser.close()
