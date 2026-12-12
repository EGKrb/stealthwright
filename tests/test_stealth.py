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
