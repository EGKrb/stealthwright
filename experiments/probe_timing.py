"""Cost of console calls: with the Runtime domain enabled, each one is serialized for DevTools."""
import sys
from playwright.sync_api import sync_playwright

PROBE = r"""
() => {
  const measure = (fn) => { let best = Infinity; for (let r = 0; r < 5; r++) { const t = performance.now(); fn(); best = Math.min(best, performance.now() - t); } return +best.toFixed(2); };
  return {
    short: measure(() => { for (let i = 0; i < 2000; i++) console.log('x'); }),
    object: measure(() => { for (let i = 0; i < 2000; i++) console.log({ a: i, b: [1, 2, 3] }); }),
    error: measure(() => { for (let i = 0; i < 300; i++) console.debug(new Error('x')); }),
    work: measure(() => { let s = 0; for (let i = 0; i < 2e6; i++) s += i % 7; return s; }),
  };
}
"""

def run(pkg):
    mod = __import__(pkg + ".sync_api", fromlist=["sync_playwright"])
    with mod.sync_playwright() as p:
        b = p.chromium.launch(channel="chrome", headless=True)
        page = b.new_page()
        page.goto("data:text/html,<p>x</p>")
        kw = {"isolated_context": False} if pkg == "stealthwright" else {}
        for _ in range(2):
            print(pkg, page.evaluate(PROBE, **kw))
        b.close()

run(sys.argv[1])
