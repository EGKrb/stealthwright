"""Which document gives navigator.userAgentData without a network: data: URL or initial about:blank."""
import json
from stealthwright.sync_api import sync_playwright
with sync_playwright() as p:
    b = p.chromium.launch(channel="chrome", headless=True)
    bs = b.new_browser_cdp_session()
    for url in ("about:blank", "data:text/html,", ):
        ctx = bs.send("Target.createBrowserContext", {"disposeOnDetach": True})["browserContextId"]
        t = bs.send("Target.createTarget", {"url": url, "browserContextId": ctx})["targetId"]
        print(url, t)
        bs.send("Target.disposeBrowserContext", {"browserContextId": ctx})
    page = b.new_page()
    page.goto("data:text/html,x")
    print("data:", page.evaluate("isSecureContext && JSON.stringify(navigator.userAgentData)"))
    b.close()
