"""Checks the CDP behaviour stealthwright relies on, on a CDP session where Runtime is never enabled."""
import asyncio
from playwright.async_api import async_playwright

async def main():
    async with async_playwright() as p:
        browser = await p.chromium.launch(channel="chrome", headless=True)
        page = await browser.new_page()
        await page.goto("data:text/html,<iframe srcdoc='<p>child</p>'></iframe><p>top</p>")
        s = await page.context.new_cdp_session(page)
        events = []
        s.on("Runtime.bindingCalled", lambda e: events.append(("bindingCalled", e)))
        s.on("Runtime.executionContextCreated", lambda e: events.append(("ctxCreated", e)))
        tree = (await s.send("Page.getFrameTree"))["frameTree"]
        top = tree["frame"]["id"]; child = tree["childFrames"][0]["frame"]["id"]
        for fid in (top, child):
            iso = await s.send("Page.createIsolatedWorld", {"frameId": fid, "worldName": "w", "grantUniveralAccess": True})
            doc = await s.send("Runtime.evaluate", {"expression": "document", "contextId": iso["executionContextId"]})
            node = await s.send("DOM.describeNode", {"objectId": doc["result"]["objectId"]})
            main = await s.send("DOM.resolveNode", {"backendNodeId": node["node"]["backendNodeId"]})
            oid = main["object"]["objectId"]
            ctx = int(oid.split(".")[1])
            r = await s.send("Runtime.evaluate", {"expression": "document.body.innerText + '|' + typeof window.__marker", "contextId": ctx, "returnByValue": True})
            print("frame", fid[:8], "iso", iso["executionContextId"], "objectId", oid, "-> main ctx", ctx, "=", r["result"]["value"])
        # binding without Runtime.enable
        await page.evaluate("window.__marker = 1")
        g = await s.send("Runtime.evaluate", {"expression": "globalThis", "returnByValue": False})
        mainctx = int(g["result"]["objectId"].split(".")[1])
        await s.send("Runtime.addBinding", {"name": "zzbind", "executionContextId": mainctx})
        r = await s.send("Runtime.evaluate", {"expression": "typeof zzbind === 'function' && (zzbind('hello'), 'called')", "contextId": mainctx, "returnByValue": True})
        print("binding in main:", r["result"]["value"])
        await asyncio.sleep(0.3)
        print("events:", [(k, e.get("payload") or e.get("context", {}).get("id")) for k, e in events])
        # persistence across navigation of a binding added without executionContextId
        await s.send("Runtime.addBinding", {"name": "zzglobal"})
        await page.goto("data:text/html,<p>again</p>")
        r = await s.send("Runtime.evaluate", {"expression": "typeof zzglobal", "returnByValue": True})
        print("global binding after nav:", r["result"]["value"])
        await browser.close()

asyncio.run(main())
