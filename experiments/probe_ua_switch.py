"""--user-agent switch in headless: page, service worker and client hints."""
import functools, http.server, threading
from stealthwright.sync_api import sync_playwright
h = functools.partial(http.server.SimpleHTTPRequestHandler, directory="tests")
class Q(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a): pass
httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Q, directory="tests")); threading.Thread(target=httpd.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{httpd.server_address[1]}"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
import os
os.environ["STEALTHWRIGHT_KEEP_HEADLESS_USER_AGENT"] = "1"
with sync_playwright() as p:
    b = p.chromium.launch(channel="chrome", headless=True, args=[f"--user-agent={UA}"])
    page = b.new_page()
    with page.context.expect_event("serviceworker") as w:
        page.goto(base + "/pages/sw.html")
    print("sw:", w.value.evaluate("navigator.userAgent + ' brands=' + navigator.userAgentData.brands.map(b => b.brand)"))
    print("page:", page.evaluate("navigator.userAgent + ' brands=' + navigator.userAgentData.brands.map(b => b.brand)", isolated_context=False))
    print(page.evaluate("navigator.userAgentData.getHighEntropyValues(['platformVersion','fullVersionList']).then(JSON.stringify)", isolated_context=False))
    b.close()
