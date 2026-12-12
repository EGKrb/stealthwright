"""Console messages, page errors and exposed functions, without the Runtime domain."""

import pytest

from conftest import HEADLESS

PROBE = """() => {
    const best = (fn) => { let r = Infinity; for (let i = 0; i < 7; i++) { const t = performance.now(); fn(); r = Math.min(r, performance.now() - t); } return Math.max(r, 0.05); };
    const work = best(() => { let s = 0; for (let i = 0; i < 2e6; i++) s += i % 7; return s; });
    const logging = best(() => { for (let i = 0; i < 2000; i++) console.log({ a: i, b: [1, 2, 3] }); });
    const deep = best(() => { const f = (n) => n ? f(n - 1) : (() => { throw 1; })(); for (let i = 0; i < 300; i++) { try { f(50); } catch (e) {} } });
    return { console: logging / work, throwing: deep / work };
}"""


def wait_until(page, condition, timeout=5000):
    for _ in range(timeout // 50):
        if condition():
            return
        page.wait_for_timeout(50)
    assert condition()


def costs(page):
    """Median of a few runs of the timing probe a page can run on itself."""
    runs = [page.evaluate(PROBE, isolated_context=False) for _ in range(3)]
    return {key: sorted(run[key] for run in runs)[1] for key in runs[0]}


def test_console_messages(page, server):
    messages = []
    page.on("console", messages.append)
    page.goto(f"{server}/pages/events.html")
    page.click("#log")
    page.click("#warn")
    page.wait_for_timeout(200)
    texts = [(m.type, m.text) for m in messages]
    assert ("log", "parsed events") in texts
    assert ("log", "clicked 42") in texts
    assert ("warning", "careful") in texts
    parsed = next(m for m in messages if m.text == "parsed events")
    assert parsed.location["url"].endswith("/pages/events.html")
    assert parsed.page == page


def test_expect_console_message(page, server):
    page.goto(f"{server}/pages/events.html")
    with page.expect_console_message() as info:
        page.click("#log")
    assert info.value.text == "clicked 42"


def test_context_console_and_worker_console(page, server):
    messages = []
    page.context.on("console", messages.append)
    page.goto(f"{server}/pages/events.html")
    page.click("#worker")
    wait_until(page, lambda: any(m.text.startswith("from the worker") for m in messages))
    texts = [m.text for m in messages]
    assert "parsed events" in texts
    worker_messages = [m for m in messages if m.text.startswith("from the worker")]
    assert worker_messages, texts
    assert worker_messages[0].worker is not None


def test_console_domain_only_while_listening(page, server):
    page.goto(f"{server}/pages/events.html")
    quiet = costs(page)
    listener = lambda message: None  # noqa: E731
    page.on("console", listener)
    page.wait_for_timeout(100)
    listening = costs(page)
    page.remove_listener("console", listener)
    page.wait_for_timeout(100)
    after = costs(page)
    assert quiet["console"] < 6, quiet
    assert listening["console"] > quiet["console"], (quiet, listening)
    assert after["console"] < 6, after


def test_page_errors(page, server):
    errors = []
    page.on("pageerror", errors.append)
    page.goto(f"{server}/pages/events.html")
    page.click("#caught")
    page.click("#throw")
    page.click("#reject")
    page.wait_for_timeout(300)
    messages = [e.message for e in errors]
    assert "boom from the page" in messages, messages
    assert "rejected in the page" in messages, messages
    assert "caught" not in messages
    boom = next(e for e in errors if e.message == "boom from the page")
    assert boom.name == "TypeError"
    assert "events.html" in boom.stack


def test_expect_page_error(page, server):
    page.goto(f"{server}/pages/events.html")
    with page.expect_event("pageerror") as info:
        page.click("#throw")
    assert info.value.message == "boom from the page"


def test_context_web_errors(page, server):
    errors = []
    page.context.on("weberror", errors.append)
    page.goto(f"{server}/pages/events.html")
    page.click("#throw")
    page.wait_for_timeout(300)
    assert [e.error.message for e in errors] == ["boom from the page"]
    assert errors[0].page == page


def test_debugger_only_while_listening(page, server):
    page.goto(f"{server}/pages/events.html")
    quiet = costs(page)
    listener = lambda error: None  # noqa: E731
    page.on("pageerror", listener)
    page.wait_for_timeout(100)
    listening = costs(page)
    page.remove_listener("pageerror", listener)
    page.wait_for_timeout(100)
    after = costs(page)
    assert listening["throwing"] > 2 * quiet["throwing"], (quiet, listening)
    assert after["throwing"] < 2 * quiet["throwing"], (quiet, after)


def test_debugger_statements_do_not_pause(page, server):
    page.on("pageerror", lambda error: None)
    page.goto(f"{server}/pages/events.html")
    assert page.evaluate("() => { debugger; return 1; }", isolated_context=False) == 1


def test_exposed_function_from_document_start(page, server):
    page.expose_function("early", lambda a, b: a + b)
    page.add_init_script("window.fromInitScript = window.early(1, 2);")
    for _ in range(2):
        page.goto(f"{server}/pages/events.html")
        assert page.evaluate("window.earlyResult", isolated_context=False) == 42
        assert page.evaluate("window.fromInitScript", isolated_context=False) == 3


def test_exposed_binding_from_document_start_in_iframe(page, server):
    page.expose_binding("whereFrom", lambda source: source["frame"].url)
    page.add_init_script("window.origin_ = window.whereFrom();")
    page.goto(f"{server}/pages/app.html")
    child = next(f for f in page.frames if f.url.endswith("child.html"))
    assert child.evaluate("window.origin_", isolated_context=False).endswith("child.html")
    assert page.evaluate("window.origin_", isolated_context=False).endswith("app.html")


@pytest.mark.skipif(not HEADLESS, reason="headless only")
def test_headless_user_agent(page, server):
    headers = {}
    page.route("**/pages/hdr", lambda route: (headers.update(route.request.headers), route.fulfill(body="ok")))
    page.goto(f"{server}/pages/events.html")
    user_agent = page.evaluate("navigator.userAgent", isolated_context=False)
    assert "Headless" not in user_agent and "Chrome/" in user_agent
    page.evaluate("fetch('/pages/hdr')", isolated_context=False)
    assert headers["user-agent"] == user_agent
    # launched with --user-agent: the browser itself no longer says HeadlessChrome
    assert page.context.browser.new_browser_cdp_session().send("Browser.getVersion")["userAgent"] == user_agent


@pytest.mark.skipif(not HEADLESS, reason="headless only")
def test_headless_client_hints(page, server):
    page.goto(f"{server}/pages/events.html")
    hints = page.evaluate("""async () => ({
        brands: navigator.userAgentData.brands.map((b) => b.brand),
        high: await navigator.userAgentData.getHighEntropyValues(['platformVersion', 'fullVersionList', 'architecture', 'bitness']),
    })""", isolated_context=False)
    assert hints["brands"] and not any("Headless" in brand for brand in hints["brands"])
    assert hints["high"]["platformVersion"] and hints["high"]["architecture"] and hints["high"]["fullVersionList"]


@pytest.mark.skipif(not HEADLESS, reason="headless only")
def test_headless_user_agent_in_workers(page, server):
    messages = []
    page.on("console", messages.append)
    page.goto(f"{server}/pages/events.html")
    page.click("#worker")
    wait_until(page, lambda: any(m.text.startswith("from the worker") for m in messages))
    assert "from the worker chrome" in [m.text for m in messages]


def test_user_agent_option_still_wins(stealth, server):
    context = stealth.new_context(user_agent="custom agent/1.0")
    page = context.new_page()
    page.goto(f"{server}/pages/events.html")
    assert page.evaluate("navigator.userAgent", isolated_context=False) == "custom agent/1.0"
    context.close()


@pytest.mark.skipif(not HEADLESS, reason="headless only")
def test_headless_service_workers(page, server):
    """The user agent of a service worker comes from the browser at its start (the --user-agent
    switch reaches it, CDP does not), its client hints from the driver."""
    with page.context.expect_event("serviceworker") as worker_info:
        page.goto(f"{server}/pages/sw.html")
    worker = worker_info.value
    assert worker.evaluate("navigator.userAgent") == page.evaluate("navigator.userAgent", isolated_context=False)
    assert "Headless" not in worker.evaluate("navigator.userAgent")
    hints = worker.evaluate("navigator.userAgentData.getHighEntropyValues(['platformVersion', 'fullVersionList'])")
    assert hints["platformVersion"] and hints["fullVersionList"]
    assert not any("Headless" in b["brand"] for b in hints["brands"])
