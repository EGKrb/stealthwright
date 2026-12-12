"""What headless Chrome reveals of itself: user agent and client hints, in the page and in workers."""
import json, sys
from stealthwright.sync_api import sync_playwright
HINTS = "async () => ({ua: navigator.userAgent, brands: navigator.userAgentData && navigator.userAgentData.brands, high: navigator.userAgentData && await navigator.userAgentData.getHighEntropyValues(['architecture','bitness','fullVersionList','model','platformVersion','uaFullVersion','wow64','formFactors'])})"
headless = sys.argv[1] == "1"
with sync_playwright() as p:
    b = p.chromium.launch(channel="chrome", headless=headless)
    page = b.new_page()
    page.route("https://example.test/", lambda r: r.fulfill(body="<p>x</p>", content_type="text/html"))
    page.goto("https://example.test/")
    print(json.dumps(page.evaluate(HINTS, isolated_context=False), indent=1))
    hdr = {}
    page.route("https://example.test/h", lambda r: (hdr.update(r.request.headers), r.fulfill(body="ok")))
    page.evaluate("fetch('/h')", isolated_context=False)
    print({k: v for k, v in hdr.items() if 'agent' in k or k.startswith('sec-ch')})
    b.close()
