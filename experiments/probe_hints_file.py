import sys, pathlib
from stealthwright.sync_api import sync_playwright
with sync_playwright() as p:
    b = p.chromium.launch(channel="chrome", headless=True)
    page = b.new_page()
    for f in sys.argv[1:]:
        page.goto(pathlib.Path(f).resolve().as_uri())
        print(f, page.evaluate("isSecureContext + ' ' + JSON.stringify(navigator.userAgentData)"))
    b.close()
