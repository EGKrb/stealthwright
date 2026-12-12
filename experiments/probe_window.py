"""Window and screen geometry a page sees, headless and headed."""
from stealthwright.sync_api import sync_playwright
JS = """() => ({ inner: [innerWidth, innerHeight], outer: [outerWidth, outerHeight], screen: [screen.width, screen.height],
  avail: [screen.availWidth, screen.availHeight, screen.availLeft, screen.availTop], pos: [screenX, screenY], dpr: devicePixelRatio,
  colorDepth: screen.colorDepth, visual: [visualViewport.width, visualViewport.height], isExtended: screen.isExtended,
  orientation: screen.orientation && screen.orientation.type })"""
CASES = [
    ("headless default", dict(headless=True), {}),
    ("headless no_viewport", dict(headless=True), dict(no_viewport=True)),
    ("headless (stealthwright)", dict(headless=True), {}),
    ("headed no_viewport", dict(headless=False), dict(no_viewport=True)),
    ("headed default", dict(headless=False), {}),
]
with sync_playwright() as p:
    for name, launch, ctx in CASES:
        b = p.chromium.launch(channel="chrome", **launch)
        page = b.new_context(**ctx).new_page()
        page.goto("data:text/html,x")
        print(f"{name:36}", page.evaluate(JS, isolated_context=False))
        b.close()
