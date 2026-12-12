"""Detection: what a page can see of the automation, compared with stock Playwright."""

import concurrent.futures
import json
from importlib import resources

import pytest

from conftest import CHANNEL, HEADLESS


def collect(page, server):
    page.goto(f"{server}/pages/detect.html")
    page.wait_for_selector("#status:has-text('ready')")
    return page.evaluate("window.__collect()", isolated_context=False)


def test_stock_playwright_is_detected(server):
    """The probes are meaningful: they catch stock Playwright."""
    playwright_api = pytest.importorskip("playwright.sync_api")

    def run():
        with playwright_api.sync_playwright() as p:
            browser = p.chromium.launch(channel=CHANNEL, headless=HEADLESS)
            page = browser.new_page()
            page.goto(f"{server}/pages/detect.html")
            signals = page.evaluate("window.__collect()")
            browser.close()
            return signals

    # The stealthwright fixtures keep an event loop running on this thread.
    with concurrent.futures.ThreadPoolExecutor(1) as executor:
        signals = executor.submit(run).result()
    assert signals["cdpRuntime"] is True
    assert signals["webdriver"] is True


def test_runtime_domain_not_visible(page, server):
    assert collect(page, server)["cdpRuntime"] is False


def test_navigator_webdriver(page, server):
    assert collect(page, server)["webdriver"] is False


def test_no_automation_globals(page, server):
    page.expose_function("add", lambda a, b: a + b)
    assert collect(page, server)["automationGlobals"] == []


def test_runtime_domain_not_visible_after_navigations(page, server):
    for _ in range(3):
        signals = collect(page, server)
    assert signals["cdpRuntime"] is False


def test_runtime_domain_not_visible_in_workers(page, server):
    page.goto(f"{server}/pages/worker.html")
    page.wait_for_function("() => window.worker", isolated_context=False)
    worker = page.workers[0] if page.workers else page.wait_for_event("worker")
    assert worker.evaluate("self.workerValue") == 7
    probe = """() => {
        const best = (fn) => { let r = Infinity; for (let i = 0; i < 5; i++) { const t = performance.now(); fn(); r = Math.min(r, performance.now() - t); } return Math.max(r, 0.1); };
        const logging = best(() => { for (let i = 0; i < 2000; i++) console.log({ a: i, b: [1, 2, 3] }); });
        const work = best(() => { let s = 0; for (let i = 0; i < 2e6; i++) s += i % 7; return s; });
        return logging / work;
    }"""
    assert worker.evaluate(probe) < 15


def test_build_info():
    info = json.loads(resources.files("stealthwright").joinpath("_stealthwright.json").read_text())
    assert "page Runtime.enable" in info["driver_patches"]


def test_no_binding_global(page, server):
    """Runtime.addBinding leaves a native function without a name on the global object."""
    page.expose_function("add", lambda a, b: a + b)
    page.goto(f"{server}/pages/detect.html")
    found = page.evaluate("""() => Object.getOwnPropertyNames(window).filter((name) => {
        const descriptor = Object.getOwnPropertyDescriptor(window, name);
        const value = descriptor && descriptor.value;
        return typeof value === "function" && value.name === "" && /\\[native code\\]/.test(Function.prototype.toString.call(value));
    })""", isolated_context=False)
    assert found == []
    assert page.evaluate("window.add(2, 3)", isolated_context=False) == 5


def test_ipc_flooding_protection(page, server):
    page.goto(f"{server}/pages/detect.html")
    applied = page.evaluate("""() => {
        let applied = 0;
        for (let i = 0; i < 300; i++) {
            try { history.replaceState({ i }, "", location.href); if (history.state && history.state.i === i) applied++; } catch (e) {}
        }
        return applied;
    }""", isolated_context=False)
    assert applied <= 200


def test_chrome_features_kept(page):
    """Playwright turns off MediaRouter (Fingerprint then reports chromium_automation) and
    ThirdPartyStoragePartitioning (an iframe nested in another site reads first-party storage)."""
    page.goto("chrome://version")
    command_line = page.inner_text("#command_line")
    disabled = next((a.split("=", 1)[1].split(",") for a in command_line.split() if a.startswith("--disable-features=")), [])
    assert "MediaRouter" not in disabled
    assert "ThirdPartyStoragePartitioning" not in disabled
    assert "--disable-ipc-flooding-protection" not in command_line


GEOMETRY = """() => ({
    inner: [innerWidth, innerHeight], outer: [outerWidth, outerHeight],
    screen: [screen.width, screen.height], avail: [screen.availWidth, screen.availHeight],
    scrollbar: innerWidth - document.documentElement.clientWidth,
})"""


@pytest.mark.skipif(not HEADLESS, reason="headless only")
def test_headless_window_geometry(page, server):
    """No 1280x720 viewport on a 1280x720 screen without taskbar, and scrollbars as in a window."""
    page.goto(f"{server}/pages/detect.html")
    page.evaluate("document.body.style.height = '5000px'", isolated_context=False)
    g = page.evaluate(GEOMETRY, isolated_context=False)
    assert g["inner"] != [1280, 720]
    assert g["screen"] == [1920, 1080]
    assert g["avail"][1] < g["screen"][1]  # a taskbar or a menu bar
    assert g["outer"][0] <= g["avail"][0] and g["outer"][1] <= g["avail"][1]
    assert g["inner"][1] < g["outer"][1]  # browser UI above the page (not in chromium-headless-shell)
    assert g["scrollbar"] > 0


def test_explicit_viewport_wins(stealth, server):
    context = stealth.new_context(viewport={"width": 800, "height": 600})
    page = context.new_page()
    page.goto(f"{server}/pages/detect.html")
    assert page.evaluate(GEOMETRY, isolated_context=False)["inner"] == [800, 600]
    context.close()


@pytest.mark.skipif(not HEADLESS, reason="headless only")
def test_window_size_argument_wins(server):
    from stealthwright.sync_api import sync_playwright

    def run():
        with sync_playwright() as p:
            browser = p.chromium.launch(channel=CHANNEL, headless=True, args=["--window-size=1000,700"])
            page = browser.new_page()
            page.goto(f"{server}/pages/detect.html")
            geometry = page.evaluate(GEOMETRY, isolated_context=False)
            browser.close()
            return geometry

    with concurrent.futures.ThreadPoolExecutor(1) as executor:
        geometry = executor.submit(run).result()
    assert geometry["outer"] == [1000, 700]


def png_size(data):
    return int.from_bytes(data[16:20], "big"), int.from_bytes(data[20:24], "big")


@pytest.mark.skipif(not HEADLESS, reason="headless only")
def test_screenshots_leave_scrollbars_out(page, server):
    page.goto(f"{server}/pages/detect.html")
    page.evaluate("document.body.style.height = '5000px'", isolated_context=False)
    client = page.evaluate("[document.documentElement.clientWidth, document.documentElement.clientHeight]")
    assert png_size(page.screenshot()) == tuple(client)
    assert png_size(page.screenshot(full_page=True))[0] == client[0]


@pytest.mark.skipif(not HEADLESS, reason="headless only")
def test_headless_without_channel_uses_full_chromium(server, monkeypatch):
    """chromium-headless-shell has no window frame: outerHeight == innerHeight."""
    from stealthwright.sync_api import sync_playwright

    monkeypatch.setenv("STEALTHWRIGHT_BUNDLED_CHROMIUM", "1")  # read by the driver when it starts

    def run():
        with sync_playwright() as p:
            if not __import__("os").path.exists(p.chromium.executable_path):
                return None
            browser = p.chromium.launch(headless=True)
            page = browser.new_page()
            page.goto(f"{server}/pages/detect.html")
            geometry = page.evaluate(GEOMETRY, isolated_context=False)
            user_agent = page.evaluate("navigator.userAgent", isolated_context=False)
            browser.close()
            return geometry, user_agent

    with concurrent.futures.ThreadPoolExecutor(1) as executor:
        result = executor.submit(run).result()
    if result is None:
        pytest.skip("Chromium is not installed")
    geometry, user_agent = result
    assert geometry["inner"][1] < geometry["outer"][1]
    assert "Headless" not in user_agent


def test_installed_chrome_by_default(server):
    """Without a channel, the installed Google Chrome: Playwright's Chromium has no "Google Chrome"
    brand in its client hints, and no Widevine."""
    from stealthwright.sync_api import sync_playwright

    def run():
        with sync_playwright() as p:
            try:
                chrome = p.chromium.launch(channel="chrome", headless=True)
            except Exception:
                return None
            chrome_version = chrome.version
            chrome.close()
            browser = p.chromium.launch(headless=HEADLESS)
            page = browser.new_page()
            page.goto(f"{server}/pages/detect.html")
            brands = page.evaluate("navigator.userAgentData.brands.map((b) => b.brand)", isolated_context=False)
            version = browser.version
            browser.close()
            return chrome_version, version, brands

    with concurrent.futures.ThreadPoolExecutor(1) as executor:
        result = executor.submit(run).result()
    if result is None:
        pytest.skip("Google Chrome is not installed")
    chrome_version, version, brands = result
    assert version == chrome_version
    assert "Google Chrome" in brands
