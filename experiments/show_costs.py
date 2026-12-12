import sys; sys.path.insert(0, "tests")
from test_events import costs
from stealthwright.sync_api import sync_playwright
with sync_playwright() as p:
    b = p.chromium.launch(channel="chrome", headless=True)
    page = b.new_page(); page.goto("data:text/html,x")
    print("quiet      ", costs(page))
    f = lambda m: None
    page.on("console", f); page.wait_for_timeout(100); print("console    ", costs(page)); page.remove_listener("console", f); page.wait_for_timeout(100)
    page.on("pageerror", f); page.wait_for_timeout(100); print("pageerror  ", costs(page)); page.remove_listener("pageerror", f); page.wait_for_timeout(100)
    print("quiet again", costs(page))
    print(page.evaluate("navigator.userAgent"), b.version)
    b.close()
