"""Firefox and WebKit: what a page can see of the automation, and the events that still work."""

import concurrent.futures
import os
import sys
import time

import pytest

from conftest import HEADLESS

BROWSERS = ["firefox", "webkit"]

WEBDRIVER_GETTER = """() => {
    const descriptor = Object.getOwnPropertyDescriptor(Navigator.prototype, 'webdriver');
    const get = descriptor.get;
    // First: SpiderMonkey creates name and length when they are first read, in that order.
    const keys = Reflect.ownKeys(get).map(String);
    const frame = document.createElement('iframe');
    document.body.append(frame);
    return {
        value: navigator.webdriver,
        name: get.name,
        length: get.length,
        source: Function.prototype.toString.call(get),
        keys,
        enumerable: descriptor.enumerable,
        configurable: descriptor.configurable,
        inFrame: frame.contentWindow.navigator.webdriver,
    };
}"""

WORKER_LOG = """() => new Promise((resolve) => {
    const source = "console.log('from the worker'); postMessage(0)";
    const worker = new Worker(URL.createObjectURL(new Blob([source], {type: 'text/javascript'})));
    worker.onmessage = () => resolve();
})"""


@pytest.fixture(scope="module", params=BROWSERS)
def other(request, playwright):
    browser = getattr(playwright, request.param).launch(headless=HEADLESS)
    yield browser
    browser.close()


@pytest.fixture
def context(other):
    context = other.new_context()
    yield context
    context.close()


def wait_until(page, condition, timeout=5):
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        page.wait_for_timeout(50)


def collect(page, server):
    page.goto(f"{server}/pages/detect.html")
    page.wait_for_selector("#status:has-text('ready')")
    return page.evaluate("window.__collect()", isolated_context=False)


@pytest.mark.parametrize("name", BROWSERS)
def test_stock_playwright_is_detected(server, name):
    """The probes catch stock Playwright in Firefox and WebKit too."""
    playwright_api = pytest.importorskip("playwright.sync_api")

    def run():
        with playwright_api.sync_playwright() as p:
            browser = getattr(p, name).launch(headless=HEADLESS)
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


def test_detect_page(context, server):
    signals = collect(context.new_page(), server)
    assert signals["cdpRuntime"] is False, signals["consoleCostRatio"]
    assert signals["webdriver"] is False
    assert signals["automationGlobals"] == []


def test_webdriver_getter_looks_native(context, server):
    page = context.new_page()
    # The first about:blank of the page, then a document of the server.
    assert page.evaluate("navigator.webdriver", isolated_context=False) is False
    page.goto(f"{server}/pages/detect.html")
    getter = page.evaluate(WEBDRIVER_GETTER, isolated_context=False)
    assert getter == {
        "value": False,
        "name": "get webdriver",
        "length": 0,
        "source": "function webdriver() {\n    [native code]\n}",
        "keys": ["length", "name"],
        "enumerable": True,
        "configurable": True,
        "inFrame": False,
    }


def test_console_while_listening(context, server):
    page = context.new_page()
    page.goto(f"{server}/pages/detect.html")
    page.evaluate("console.log('before the listener')", isolated_context=False)
    messages = []
    page.on("console", messages.append)
    page.evaluate("console.log('hello', 42)", isolated_context=False)
    wait_until(page, lambda: messages)
    page.evaluate(WORKER_LOG, isolated_context=False)
    wait_until(page, lambda: len(messages) == 2)
    page.wait_for_timeout(200)
    assert [m.text for m in messages] == ["hello 42", "from the worker"]
    assert messages[0].args[1].json_value() == 42
    assert messages[1].worker is not None
    # The console costs the page again only while a client listens.
    assert page.evaluate("window.__collect()", isolated_context=False)["cdpRuntime"] is True
    page.remove_listener("console", messages.append)
    assert page.evaluate("window.__collect()", isolated_context=False)["cdpRuntime"] is False


def test_context_console_reaches_new_pages(context, server):
    messages = []
    context.on("console", messages.append)
    page = context.new_page()
    page.goto(f"{server}/pages/detect.html")
    page.evaluate("console.log('in the page')", isolated_context=False)
    with page.expect_popup() as popup_info:
        page.evaluate("window.open('about:blank') && 0", isolated_context=False)
    popup = popup_info.value
    popup.evaluate("console.log('in the popup')", isolated_context=False)
    wait_until(page, lambda: len(messages) == 2)
    assert [m.text for m in messages] == ["in the page", "in the popup"]
    assert messages[1].page == popup


def test_page_errors(context, server):
    page = context.new_page()
    page.goto(f"{server}/pages/detect.html")
    errors = []
    page.on("pageerror", errors.append)
    page.evaluate("setTimeout(() => { throw new Error('boom') })", isolated_context=False)
    wait_until(page, lambda: errors)
    assert errors[0].message == "boom"


def test_no_binding_global(context, server):
    page = context.new_page()
    page.expose_function("add", lambda a, b: a + b)
    page.goto(f"{server}/pages/detect.html")
    found = page.evaluate("""() => Object.getOwnPropertyNames(window).filter((name) => {
        const descriptor = Object.getOwnPropertyDescriptor(window, name);
        const value = descriptor && descriptor.value;
        return typeof value === "function" && value.name === "" && /\\[native code\\]/.test(Function.prototype.toString.call(value));
    })""", isolated_context=False)
    assert found == []
    assert page.evaluate("window.add(2, 3)", isolated_context=False) == 5


def test_set_content(context):
    page = context.new_page()
    page.set_content("<p>first</p>")
    page.set_content("<p>second</p><script>document.title = document.readyState</script>")
    assert page.inner_text("p") == "second"
    assert page.title() == "loading"
    assert page.evaluate("document.readyState") == "complete"


def test_set_content_chromium(page):
    """setContent waited for a console message, which the console of the session no longer sends."""
    page.set_content("<p>hello</p>", wait_until="domcontentloaded")
    page.set_content("<p>hello again</p>")
    assert page.inner_text("p") == "hello again"


@pytest.mark.skipif(sys.platform == "darwin", reason="the platform of a Mac is already MacIntel")
def test_webkit_platform_of_the_user_agent(playwright):
    browser = playwright.webkit.launch(headless=HEADLESS)
    try:
        page = browser.new_page()
        user_agent, platform = page.evaluate("[navigator.userAgent, navigator.platform]", isolated_context=False)
        if "(Macintosh;" in user_agent:
            assert platform == "MacIntel"
        windows = browser.new_page(user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/605.1.15 (KHTML, like Gecko)")
        assert windows.evaluate("navigator.platform", isolated_context=False) != "MacIntel"
    finally:
        browser.close()


def test_firefox_install_left_as_it_is(playwright):
    """The driver launches a copy of hard links next to the install, with its own omni.ja."""
    executable = playwright.firefox.executable_path
    install = os.path.dirname(executable)
    revision = os.path.dirname(install)
    browser = playwright.firefox.launch(headless=True)
    browser.close()
    copies = [name for name in os.listdir(revision) if name.startswith("stealthwright-")]
    assert len(copies) == 1
    copy = os.path.join(revision, copies[0])
    assert os.path.exists(os.path.join(copy, ".stealthwright"))
    assert os.path.samefile(os.path.join(install, "xul.dll" if os.name == "nt" else "application.ini"),
                            os.path.join(copy, "xul.dll" if os.name == "nt" else "application.ini"))
    assert not os.path.samefile(os.path.join(install, "omni.ja"), os.path.join(copy, "omni.ja"))
