"""Emulation.setUserAgentOverride without and with userAgentMetadata: what happens to client hints."""
import json
from stealthwright.sync_api import sync_playwright
HINTS = "async () => ({ua: navigator.userAgent, brands: navigator.userAgentData.brands.map(b => b.brand), high: await navigator.userAgentData.getHighEntropyValues(['platformVersion','fullVersionList'])})"
with sync_playwright() as p:
    b = p.chromium.launch(channel="chrome", headless=True)
    page = b.new_page()
    page.route("https://example.test/", lambda r: r.fulfill(body="<p>x</p>", content_type="text/html"))
    page.goto("https://example.test/")
    s = page.context.new_cdp_session(page)
    real = page.evaluate(HINTS)
    ua = real["ua"].replace("HeadlessChrome/", "Chrome/")
    s.send("Emulation.setUserAgentOverride", {"userAgent": ua})
    page.goto("https://example.test/")
    print("no metadata:", json.dumps(page.evaluate(HINTS)))
    # the root session: does a browser-level CDP call exist?
    bs = b.new_browser_cdp_session()
    try:
        print(bs.send("Browser.getVersion"))
    except Exception as e: print(e)
    b.close()
