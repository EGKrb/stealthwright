"""Which page-side probes notice the Runtime domain of stock Playwright on this Chrome?"""
import sys
from playwright.sync_api import sync_playwright

PROBES = r"""
async () => {
  const out = {};
  const mark = (name) => () => { out[name] = true; return ''; };
  // 1: Error with a stack getter
  for (const level of ['log', 'debug', 'error']) {
    const e = new Error('x');
    Object.defineProperty(e, 'stack', { configurable: false, enumerable: false, get: mark('errorStack_' + level) });
    console[level](e);
  }
  // 2: Error subclass whose name/message are getters
  const e2 = new Error('x');
  Object.defineProperty(e2, 'message', { get: mark('errorMessage') });
  Object.defineProperty(e2, 'name', { get: mark('errorName') });
  console.log(e2);
  // 3: object getters reached by previews
  const o = {}; Object.defineProperty(o, 'p', { enumerable: true, get: mark('objectGetter') });
  console.log(o);
  // 4: toString / Symbol.toPrimitive on a function / class description
  const f = function () {}; f.toString = mark('fnToString'); console.log(f);
  // 5: Array with getter index
  const a = [1]; Object.defineProperty(a, 0, { get: mark('arrayGetter'), enumerable: true }); console.log(a);
  // 6: Date valueOf / toString
  const d = new Date(); d.toString = mark('dateToString'); d.toISOString = mark('dateIso'); console.log(d);
  // 7: Error.prepareStackTrace
  const old = Error.prepareStackTrace; Error.prepareStackTrace = (err, s) => { out.prepareStackTrace = true; return ''; };
  console.log('x'); console.trace && console.trace();
  Error.prepareStackTrace = old;
  // 8: timing of logging a large structure
  const big = Array.from({ length: 5000 }, (_, i) => ({ i, s: 'x'.repeat(20), n: { a: i } }));
  let t = performance.now(); for (let i = 0; i < 50; i++) console.log(big); out.bigLogMs = +(performance.now() - t).toFixed(1);
  t = performance.now(); for (let i = 0; i < 50; i++) console.log('short'); out.shortLogMs = +(performance.now() - t).toFixed(1);
  // 9: console.log of an Error inside a Proxy
  await new Promise((r) => setTimeout(r, 200));
  return out;
}
"""

def run(pkg):
    mod = __import__(pkg + ".sync_api", fromlist=["sync_playwright"])
    with mod.sync_playwright() as p:
        b = p.chromium.launch(channel="chrome", headless=True)
        page = b.new_page()
        page.goto("data:text/html,<p>x</p>")
        kw = {"isolated_context": False} if pkg == "stealthwright" else {}
        print(pkg, b.version, page.evaluate(PROBES, **kw))
        b.close()

run(sys.argv[1])
