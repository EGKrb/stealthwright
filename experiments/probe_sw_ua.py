"""Does Emulation/Network.setUserAgentOverride reach a service worker's navigator.userAgent?"""
import functools, http.server, threading, sys
from stealthwright.sync_api import sync_playwright
h = functools.partial(http.server.SimpleHTTPRequestHandler, directory="tests")
httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), h); threading.Thread(target=httpd.serve_forever, daemon=True).start()
url = f"http://127.0.0.1:{httpd.server_address[1]}/pages/sw.html"
with sync_playwright() as p:
    b = p.chromium.launch(channel="chrome", headless=True)
    ctx = b.new_context(user_agent="custom/1.0")
    page = ctx.new_page()
    with ctx.expect_event("serviceworker") as w:
        page.goto(url)
    sw = w.value
    print("option user_agent -> sw:", sw.evaluate("navigator.userAgent"))
    print("page:", page.evaluate("navigator.userAgent", isolated_context=False))
    print("sw fetch header:", sw.evaluate("fetch('/pages/sw.js').then(r => 'ok')"))
    b.close()
