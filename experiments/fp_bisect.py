"""Fingerprint's bot verdict for a Chrome started by hand (no automation while the page loads),
with a chosen set of switches. Playwright connects over CDP only afterwards, to read the verdict.

    python experiments/fp_bisect.py baseline playwright-switches ...
"""
import json, re, shutil, subprocess, sys, tempfile, time
from pathlib import Path
from playwright.sync_api import sync_playwright

CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
URL = "https://demo.fingerprint.com/playground"
PW_FEATURES = "AvoidUnnecessaryBeforeUnloadCheckSync,DestroyProfileOnBrowserClose,HttpsUpgrades,HttpsFirstBalancedModeAutoEnable,LensOverlay,MediaRouter,PaintHolding,SuppressFullscreenFromUnfocusedView,ThirdPartyStoragePartitioning,AvoidCorsURLLoaderRestartOnRedirect,TcpPortRandomizationWin,OptimizationHints,NetworkTimeServiceQuerying,AimEnabled,PreconnectToSearch"
PW_SWITCHES = ["--disable-field-trial-config", "--disable-background-networking", "--disable-background-timer-throttling",
    "--disable-backgrounding-occluded-windows", "--disable-back-forward-cache", "--disable-breakpad",
    "--disable-component-extensions-with-background-pages", "--no-default-browser-check", "--disable-dev-shm-usage",
    "--disable-features=" + PW_FEATURES, "--enable-features=CDPScreenshotNewSurface,SkipListAccountsWithoutGaiaCookies",
    "--allow-pre-commit-input", "--disable-hang-monitor", "--disable-prompt-on-repost", "--disable-renderer-backgrounding",
    "--force-color-profile=srgb", "--metrics-recording-only", "--optimization-guide-performance-class=8", "--no-first-run",
    "--password-store=basic", "--use-mock-keychain", "--no-service-autorun", "--disable-search-engine-choice-screen",
    "--unsafely-disable-devtools-self-xss-warnings", "--enable-unsafe-swiftshader", "--disable-stack-profiler",
    "--disable-infobars", "--disable-sync", "--do-not-de-elevate", "--no-sandbox", "--disable-blink-features=AutomationControlled"]
VARIANTS = {
    "baseline": ["--no-first-run", "--disable-blink-features=AutomationControlled"],
    "playwright-switches": PW_SWITCHES,
    "no-sandbox": ["--no-first-run", "--disable-blink-features=AutomationControlled", "--no-sandbox"],
    "switches-but-no-sandbox": [s for s in PW_SWITCHES if s != "--no-sandbox"],
}

def verdict(args, wait=15):
    profile = Path(tempfile.mkdtemp(prefix="fp-"))
    proc = subprocess.Popen([CHROME, f"--user-data-dir={profile}", "--remote-debugging-port=0", *args, URL])
    try:
        time.sleep(wait)
        port = (profile / "DevToolsActivePort").read_text().split()[0]
        with sync_playwright() as p:
            browser = p.chromium.connect_over_cdp(f"http://127.0.0.1:{port}")
            pages = [pg for c in browser.contexts for pg in c.pages]
            print("  pages:", [pg.url for pg in pages])
            page = next(pg for pg in pages if "fingerprint" in pg.url)
            text = page.inner_text("body")
            out = Path(tempfile.gettempdir()) / "fp-bisect"; out.mkdir(exist_ok=True)
            (out / f"{abs(hash(tuple(args)))}.txt").write_text(" ".join(args) + "\n" + text, encoding="utf-8")
            page.screenshot(path=str(out / f"{abs(hash(tuple(args)))}.png"))
            dims = page.evaluate("[outerHeight - innerHeight, outerWidth - innerWidth]")
            browser.close()
        lines = text.splitlines()
        index = next((i for i, l in enumerate(lines) if l.strip().upper() == "SMART SIGNALS"), 0)
        line = next((lines[i + 1] for i, l in enumerate(lines) if l.strip() == "Bot"), "?")
        bot_type = re.search(r'bot_type: "([^"]+)"', text)
        return line.strip(), bot_type.group(1) if bot_type else None, dims
    finally:
        proc.kill(); time.sleep(1)
        shutil.rmtree(profile, ignore_errors=True)

for name in [a for a in sys.argv[1:] if a != "bisect"]:
    args = VARIANTS[name] if name in VARIANTS else name.split("+")
    print(f"{name:28}", *verdict(args), flush=True)


def bisect():
    base = VARIANTS["baseline"]
    candidates = [s for s in PW_SWITCHES if s not in base and s != "--no-sandbox"]
    # --disable-features is split into one switch per feature, merged again at launch
    features = [f for s in candidates if s.startswith("--disable-features=") for f in s.split("=", 1)[1].split(",")]
    candidates = [s for s in candidates if not s.startswith("--disable-features=")] + ["F:" + f for f in features]

    def args_of(items):
        feats = [i[2:] for i in items if i.startswith("F:")]
        return base + [i for i in items if not i.startswith("F:")] + (["--disable-features=" + ",".join(feats)] if feats else [])

    def detected(items):
        line, bot_type, _ = verdict(args_of(items))
        print(f"  {len(items):2} switches -> {bot_type or line}: {items if len(items) < 8 else str(items[:3]) + '...'}", flush=True)
        return bot_type == "chromium_automation"

    while len(candidates) > 1:
        half = candidates[: len(candidates) // 2]
        if detected(half):
            candidates = half
        elif detected(candidates[len(half):]):
            candidates = candidates[len(half):]
        else:
            print("  needs both halves:", candidates)
            return
    print("culprit:", candidates)


if sys.argv[1:] == ["bisect"]:
    bisect()
