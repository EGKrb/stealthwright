"""Network.setUserAgentOverride sent to a service worker target: does navigator.userAgent change?"""
import functools, http.server, json, threading, time
from stealthwright.sync_api import sync_playwright

class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a): pass
httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory="tests"))
threading.Thread(target=httpd.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{httpd.server_address[1]}"

with sync_playwright() as p:
    b = p.chromium.launch(channel="chrome", headless=True)
    page = b.new_page()
    with page.context.expect_event("serviceworker") as w:
        page.goto(base + "/pages/sw.html")
    sw = w.value
    print("before:", sw.evaluate("navigator.userAgent"))
    bs = b.new_browser_cdp_session()
    target = next(t for t in bs.send("Target.getTargets")["targetInfos"] if t["type"] == "service_worker")
    sid = bs.send("Target.attachToTarget", {"targetId": target["targetId"], "flatten": False})["sessionId"]
    replies = []
    bs.on("Target.receivedMessageFromTarget", lambda e: replies.append(e["message"]))
    ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
    for i, (method, params) in enumerate([("Network.enable", {}), ("Network.setUserAgentOverride", {"userAgent": ua}),
                                          ("Runtime.evaluate", {"expression": "navigator.userAgent", "returnByValue": True})]):
        bs.send("Target.sendMessageToTarget", {"sessionId": sid, "message": json.dumps({"id": i + 1, "method": method, "params": params})})
    time.sleep(1)
    for r in replies:
        print("reply:", r[:200])
    print("after (playwright):", sw.evaluate("navigator.userAgent"))
    b.close()
