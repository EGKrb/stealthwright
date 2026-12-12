"""Timing cost, as a page can measure it, of Console.enable and of Debugger pausing on uncaught exceptions."""
import statistics, sys, time
from stealthwright.sync_api import sync_playwright

PROBE = """() => {
  const best = (fn) => { let r = Infinity; for (let i = 0; i < 7; i++) { const t = performance.now(); fn(); r = Math.min(r, performance.now() - t); } return Math.max(r, 0.05); };
  const work = best(() => { let s = 0; for (let i = 0; i < 2e6; i++) s += i % 7; return s; });
  const logging = best(() => { for (let i = 0; i < 2000; i++) console.log({ a: i, b: [1, 2, 3] }); });
  const throwing = best(() => { for (let i = 0; i < 2000; i++) { try { throw new Error('x'); } catch (e) {} } });
  const deep = best(() => { const f = (n) => n ? f(n - 1) : (() => { throw 1; })(); for (let i = 0; i < 300; i++) { try { f(50); } catch (e) {} } });
  const debuggerStmt = best(() => { for (let i = 0; i < 2000; i++) { debugger; } });
  return { console: logging / work, throw: throwing / work, deep: deep / work, debuggerStmt: debuggerStmt / work };
}"""

def run(mode):
    with sync_playwright() as p:
        b = p.chromium.launch(channel="chrome", headless=True)
        page = b.new_page()
        page.goto("data:text/html,<p>x</p>")
        s = page.context.new_cdp_session(page)
        paused = []
        if "console" in mode:
            s.send("Console.enable")
        if "debugger" in mode:
            s.on("Debugger.paused", lambda e: (paused.append(e["reason"]), s.send("Debugger.resume")))
            s.send("Debugger.enable")
            s.send("Debugger.setBreakpointsActive", {"active": False})
            s.send("Debugger.setPauseOnExceptions", {"state": "uncaught"})
        runs = [page.evaluate(PROBE, isolated_context=False) for _ in range(5)]
        t = time.perf_counter()
        page.evaluate("() => new Promise(r => { setTimeout(() => { throw new Error('boom'); }); setTimeout(r, 0); })", isolated_context=False)
        tail = (time.perf_counter() - t) * 1000
        b.close()
    med = {k: round(statistics.median(r[k] for r in runs), 2) for k in runs[0]}
    print(f"{mode:20} {med} paused={paused[:3]} uncaughtRoundtrip={tail:.1f}ms")

for mode in sys.argv[1:]:
    run(mode)
