"""The Playwright API keeps working without the Runtime domain."""

import asyncio
import concurrent.futures

from conftest import CHANNEL, HEADLESS


def test_navigation_and_input(page, server):
    page.goto(f"{server}/pages/app.html")
    assert page.title() == "app"
    page.fill("#name", "world")
    page.click("#go")
    assert page.locator("#out").inner_text() == "hello world"


def test_isolated_context_default(page, server):
    page.goto(f"{server}/pages/app.html")
    assert page.evaluate("typeof window.secret") == "undefined"
    assert page.evaluate("document.title") == "app"
    assert page.evaluate("window.secret", isolated_context=False) == "main-world"
    handle = page.evaluate_handle("() => document.body", isolated_context=False)
    assert handle.evaluate("b => b.tagName") == "BODY"


def test_wait_for_function(page, server):
    page.goto(f"{server}/pages/app.html")
    page.wait_for_function("() => window.late === true", isolated_context=False)
    page.wait_for_function("() => document.querySelector('#out') !== null")


def test_evaluate_after_navigations(page, server):
    for index in range(4):
        page.goto(f"{server}/pages/app.html?n={index}")
        assert page.evaluate("location.search") == f"?n={index}"
        assert page.evaluate("window.secret", isolated_context=False) == "main-world"
    page.go_back()
    assert page.evaluate("location.search") == "?n=2"
    page.reload()
    assert page.evaluate("location.search", isolated_context=False) == "?n=2"


def test_iframe(page, server):
    page.goto(f"{server}/pages/app.html")
    frame = page.frame_locator("#child")
    assert frame.locator("#child-text").inner_text() == "inside the frame"
    child = next(f for f in page.frames if f.url.endswith("child.html"))
    assert child.evaluate("window.childSecret", isolated_context=False) == "child-main"
    assert child.evaluate("typeof window.childSecret") == "undefined"


def test_expose_function(page, server):
    page.expose_function("add", lambda a, b: a + b)
    for _ in range(2):
        page.goto(f"{server}/pages/app.html")
        page.click("#sum")
        page.wait_for_selector("#total:has-text('5')")


def test_init_script(page, server):
    page.add_init_script("window.fromInit = 'yes'")
    page.goto(f"{server}/pages/app.html")
    assert page.evaluate("window.fromInit", isolated_context=False) == "yes"


def test_popup(page, server):
    page.goto(f"{server}/pages/app.html")
    with page.expect_popup() as popup_info:
        page.click("#popup")
    popup = popup_info.value
    popup.wait_for_load_state()
    assert popup.evaluate("location.search") == "?popup=1"
    assert popup.evaluate("window.secret", isolated_context=False) == "main-world"


def test_worker_evaluate(page, server):
    with page.expect_worker() as worker_info:
        page.goto(f"{server}/pages/worker.html")
    assert worker_info.value.evaluate("self.workerValue") == 7


def test_route_and_request_events(page, server):
    page.route("**/child.html", lambda route: route.fulfill(body="<p id='child-text'>routed</p>", content_type="text/html"))
    with page.expect_response("**/app.html") as response_info:
        page.goto(f"{server}/pages/app.html")
    assert response_info.value.ok
    assert page.frame_locator("#child").locator("#child-text").inner_text() == "routed"


def test_screenshot(page, server):
    page.goto(f"{server}/pages/app.html")
    assert page.screenshot()[:4] == b"\x89PNG"


def test_async_api(server):
    from stealthwright.async_api import async_playwright

    async def run():
        async with async_playwright() as p:
            browser = await p.chromium.launch(channel=CHANNEL, headless=HEADLESS)
            page = await browser.new_page()
            await page.goto(f"{server}/pages/app.html")
            title = await page.evaluate("document.title")
            secret = await page.evaluate("window.secret", isolated_context=False)
            await browser.close()
            return title, secret

    # The sync fixtures keep an event loop running on this thread.
    with concurrent.futures.ThreadPoolExecutor(1) as executor:
        assert executor.submit(asyncio.run, run()).result() == ("app", "main-world")


def test_cross_origin_iframe(page, server):
    page.goto(f"{server}/pages/cross.html")
    page.frame_locator("#oopif").locator("#child-text").wait_for()
    child = next(f for f in page.frames if "child.html" in f.url)
    assert child.evaluate("window.childSecret", isolated_context=False) == "child-main"
    assert child.evaluate("location.hostname") == "localhost"
    child.goto(child.url + "?again=1")
    assert child.evaluate("location.search", isolated_context=False) == "?again=1"


def test_persistent_context_no_viewport(server, tmp_path):
    from stealthwright.sync_api import sync_playwright

    def run():
        with sync_playwright() as p:
            context = p.chromium.launch_persistent_context(str(tmp_path / "profile"), channel=CHANNEL, headless=HEADLESS, no_viewport=True)
            page = context.pages[0]
            page.goto(f"{server}/pages/detect.html")
            signals = page.evaluate("window.__collect()", isolated_context=False)
            context.close()
            return signals

    with concurrent.futures.ThreadPoolExecutor(1) as executor:
        signals = executor.submit(run).result()
    assert signals["cdpRuntime"] is False
    assert signals["webdriver"] is False


def test_service_worker(page, server):
    with page.context.expect_event("serviceworker") as worker_info:
        page.goto(f"{server}/pages/sw.html")
    assert worker_info.value.evaluate("self.swValue") == 11
