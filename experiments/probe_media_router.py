"""What a page sees when MediaRouter is disabled (Playwright) or not (stealthwright)."""
import playwright.sync_api as stock, stealthwright.sync_api as stealth
JS = """async () => {
  const r = {};
  const timeout = (p) => Promise.race([p, new Promise((f) => setTimeout(() => f("pending"), 1500))]);
  r.presentation = "presentation" in navigator;
  r.PresentationRequest = typeof PresentationRequest;
  r.remotePlayback = "remote" in HTMLMediaElement.prototype;
  const v = document.createElement("video");
  r.remoteState = v.remote && v.remote.state;
  try { r.watch = await timeout(v.remote.watchAvailability(() => {}).then((id) => "id " + id)); } catch (e) { r.watch = e.name + ": " + e.message; }
  try { r.availability = await timeout(new PresentationRequest(["https://example.com"]).getAvailability().then((a) => "value " + a.value)); } catch (e) { r.availability = e.name + ": " + e.message; }
  return r;
}"""
for mod, kw in ((stock, {}), (stealth, {"isolated_context": False})):
    with mod.sync_playwright() as p:
        b = p.chromium.launch(channel="chrome", headless=False)
        pg = b.new_page()
        pg.route("https://x.test/", lambda r: r.fulfill(body="x", content_type="text/html"))
        pg.goto("https://x.test/")
        print(mod.__name__.split(".")[0], pg.evaluate(JS, **kw))
        b.close()
