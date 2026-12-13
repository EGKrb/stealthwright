"""Visits public bot-detection test pages and Cloudflare / DataDome protected pages, once per
configuration, and saves a screenshot and the page text of each.

    python experiments/antibot.py OUT_DIR stealth-headless stealth-headed stock-headless ...
    python experiments/antibot.py OUT_DIR stealth-headless-firefox stock-headless-webkit ...
"""
import json, re, sys, time
from pathlib import Path

SITES = {
    "rebrowser": ("https://bot-detector.rebrowser.net/", 8),
    "sannysoft": ("https://bot.sannysoft.com/", 6),
    "creepjs": ("https://abrahamjuliot.github.io/creepjs/", 20),
    "areyouabot": ("https://deviceandbrowserinfo.com/are_you_a_bot", 10),
    "browserscan": ("https://www.browserscan.net/bot-detection", 12),
    "fingerprint": ("https://demo.fingerprint.com/playground", 12),
    "cf-nowsecure": ("https://nowsecure.nl/", 15),
    "cf-challenge": ("https://www.scrapingcourse.com/cloudflare-challenge", 20),
    "cf-antibot": ("https://www.scrapingcourse.com/antibot-challenge", 20),
    "datadome-vastel": ("https://antoinevastel.com/bots/datadome", 12),
    "datadome-leboncoin": ("https://www.leboncoin.fr/", 12),
}

def run(config, out, only):
    engine, mode = config.split("-")[:2]
    api = __import__(("stealthwright" if engine == "stealth" else "playwright") + ".sync_api", fromlist=["x"])
    kw = {"isolated_context": False} if engine == "stealth" else {}
    with api.sync_playwright() as p:
        # stealth-headless-default: no channel (Playwright's own Chromium); -firefox, -webkit: those
        browser_name = "firefox" if "-firefox" in config else "webkit" if "-webkit" in config else "chromium"
        launch = {} if "-default" in config or browser_name != "chromium" else {"channel": "chrome"}
        launch["headless"] = mode == "headless"
        # stealth-headless-fp: a browserforge fingerprint applied by stealthwright.fingerprint
        if "-fp" in config:
            from stealthwright import fingerprint
            fp = fingerprint.generate(headless=launch["headless"], channel=launch.get("channel"))
            (out / f"{config}-fingerprint.json").write_text(fp.dumps(), encoding="utf-8")
            launch = fingerprint.launch_options(fp, **launch)
            print(config, "args", launch["args"], flush=True)
        browser = getattr(p, browser_name).launch(**launch)
        context = browser.new_context(no_viewport=True) if mode == "headed" else browser.new_context()
        for name, (url, wait) in SITES.items():
            if only and name not in only:
                continue
            page = context.new_page()
            # rebrowser's page checks what a script would do: an exposed function and a main-world call
            if name == "rebrowser":
                page.expose_function("exposedFn", lambda: 1)
            status = None
            try:
                response = page.goto(url, timeout=45000)
                status = response.status if response else None
                if name == "rebrowser":
                    page.evaluate("() => { try { window.dummyFn && window.dummyFn(); } catch (e) {} }", **kw)
                    page.evaluate("document.getElementsByClassName('div')")  # isolated world by default
                time.sleep(wait)
                text = page.inner_text("body", timeout=10000)
            except Exception as e:
                text = f"ERROR {e}"
            page.screenshot(path=str(out / f"{config}-{name}.png"), full_page=(name in ("sannysoft", "rebrowser")))
            (out / f"{config}-{name}.txt").write_text(f"status={status} url={page.url} title={page.title()!r}\n{text}", encoding="utf-8")
            print(config, name, status, page.title()[:60], "|", re.sub(r"\s+", " ", text)[:150], flush=True)
            page.close()
        browser.close()

out = Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
configs = [a for a in sys.argv[2:] if "-" in a and a.split("-")[0] in ("stealth", "stock")]
only = [a for a in sys.argv[2:] if a not in configs]
for config in configs:
    run(config, out, only)
