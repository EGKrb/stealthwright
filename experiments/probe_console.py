"""What CDP reports console calls and page errors without Runtime.enable, and at what cost."""
import json, sys, time
from stealthwright.sync_api import sync_playwright

RATIO = """() => {
  const best = (fn) => { let r = Infinity; for (let i = 0; i < 5; i++) { const t = performance.now(); fn(); r = Math.min(r, performance.now() - t); } return Math.max(r, 0.1); };
  const logging = best(() => { for (let i = 0; i < 2000; i++) console.log({ a: i, b: [1, 2, 3] }); });
  const work = best(() => { let s = 0; for (let i = 0; i < 2e6; i++) s += i % 7; return s; });
  return logging / work;
}"""

domains = sys.argv[1:] or ["Log"]
with sync_playwright() as p:
    b = p.chromium.launch(channel="chrome", headless=True)
    page = b.new_page()
    page.goto("data:text/html,<p>x</p>")
    s = page.context.new_cdp_session(page)
    events = []
    for d in domains:
        try:
            print(d, "enable ->", s.send(f"{d}.enable"))
        except Exception as e:
            print(d, "enable failed", e)
    for ev in ("Log.entryAdded", "Console.messageAdded", "Runtime.consoleAPICalled", "Runtime.exceptionThrown", "Audits.issueAdded"):
        s.on(ev, lambda e, ev=ev: events.append((ev, e)))
    print("ratio before calls", page.evaluate(RATIO, isolated_context=False))
    events.clear()
    page.evaluate("""() => { console.log('hello', 1, {a: 2}); console.error('bad'); console.warn('w');
      setTimeout(() => { throw new Error('boom'); }, 0); Promise.reject(new Error('rej')); }""", isolated_context=False)
    time.sleep(0.5)
    for ev, e in events:
        print(ev, json.dumps(e)[:400])
    print("ratio", page.evaluate(RATIO, isolated_context=False))
    b.close()
