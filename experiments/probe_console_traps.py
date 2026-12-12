"""Can a page notice Console.enable (getters run while building the message text)?
And does an isolated world see errors thrown in the main world?"""
import json, sys, time
from stealthwright.sync_api import sync_playwright

TRAPS = """() => {
  const hits = [];
  const o1 = { toString() { hits.push('toString'); return 'x'; } };
  const o2 = { get [Symbol.toStringTag]() { hits.push('toStringTag'); return 'X'; } };
  const o3 = { [Symbol.toPrimitive]() { hits.push('toPrimitive'); return 'p'; } };
  const e = new Error('m'); Object.defineProperty(e, 'stack', { get() { hits.push('stack'); return 's'; } });
  const e2 = new Error('m'); Object.defineProperty(e2, 'message', { get() { hits.push('message'); return 's'; } });
  const arr = []; Object.defineProperty(arr, 0, { get() { hits.push('arrayIndex'); return 1; } });
  const px = new Proxy({}, { get(t, k) { hits.push('proxy:' + String(k)); return undefined; }, ownKeys() { hits.push('proxy:ownKeys'); return []; } });
  console.log(o1, o2, o3, e, e2, arr, px);
  console.log('%s %o %d', o1, o2, o3);
  return hits;
}"""

console = sys.argv[1] == "1"
with sync_playwright() as p:
    b = p.chromium.launch(channel="chrome", headless=True)
    page = b.new_page()
    page.goto("data:text/html,<p>x</p>")
    s = page.context.new_cdp_session(page)
    msgs = []
    s.on("Console.messageAdded", lambda e: msgs.append(e["message"]["text"]))
    if console:
        s.send("Console.enable")
    print("hits", page.evaluate(TRAPS, isolated_context=False))
    time.sleep(0.3)
    print("messages", msgs)
    # isolated world: error listener
    page.evaluate("""() => { window.__seen = []; window.addEventListener('error', (e) => window.__seen.push('error:' + e.message));
        window.addEventListener('unhandledrejection', (e) => window.__seen.push('rejection:' + e.reason)); }""")
    page.evaluate("() => { setTimeout(() => { throw new Error('boom'); }); Promise.reject('rej'); }", isolated_context=False)
    time.sleep(0.3)
    print("isolated world saw", page.evaluate("window.__seen"))
    b.close()
