"""Firefox and WebKit: what a page can see of the automation, and the events that still work."""

import concurrent.futures
import os
import sys
import time

import pytest

from conftest import HEADLESS

BROWSERS = ["firefox", "webkit"]

# The cost of console calls, relative to plain JavaScript work (detect.html): 5 to 10 without the
# console of the automation, with peaks past the page's own threshold of 15 in Firefox (its clock
# is coarse); 40 to 180 with the console of Playwright.
QUIET = 30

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
    assert signals["consoleCostRatio"] < QUIET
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
    firefox = context.browser.browser_type.name == "firefox"
    if firefox:
        # As with Chromium: the text only, unless STEALTHWRIGHT_CONSOLE_ARGS=1.
        assert messages[0].args == []
    else:
        # WebKit's Console domain gives them, as in Playwright.
        assert [a.json_value() for a in messages[0].args] == ["hello", 42]
    assert messages[1].worker is not None
    # Firefox: batched, the messages cost what they cost without a listener. WebKit: the Console
    # domain costs the page again, but only while a client listens.
    ratio = page.evaluate("window.__collect()", isolated_context=False)["consoleCostRatio"]
    assert ratio < QUIET if firefox else ratio > 15
    page.remove_listener("console", messages.append)
    assert page.evaluate("window.__collect()", isolated_context=False)["consoleCostRatio"] < QUIET


CONSOLE_ARGS_SCRIPT = """
import json, sys
from stealthwright.sync_api import sync_playwright
with sync_playwright() as p:
    browser = getattr(p, sys.argv[1]).launch(headless=sys.argv[2] == "1")
    page = browser.new_page()
    messages = []
    page.on("console", messages.append)
    page.evaluate("console.log('x', 5, {a: 1}, [1, 2])", isolated_context=False)
    page.wait_for_timeout(500)
    print(json.dumps([[a.json_value() for a in m.args] for m in messages]))
    browser.close()
"""


def test_console_arguments_opt_in(other):
    """STEALTHWRIGHT_CONSOLE_ARGS=1: the arguments of console messages, as in Playwright."""
    import json
    import subprocess

    env = {**os.environ, "STEALTHWRIGHT_CONSOLE_ARGS": "1", "PYTHONIOENCODING": "utf-8"}
    output = subprocess.run([sys.executable, "-c", CONSOLE_ARGS_SCRIPT, other.browser_type.name, "1" if HEADLESS else "0"],
                            env=env, capture_output=True, text=True, timeout=120)
    assert output.returncode == 0, output.stderr
    assert json.loads(output.stdout.strip().splitlines()[-1]) == [["x", 5, {"a": 1}, [1, 2]]]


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


def test_page_errors_cost_nothing(context, server):
    """A pageerror listener does not switch the console on (WebKit gave page errors through it)."""
    page = context.new_page()
    errors = []
    page.on("pageerror", errors.append)
    assert collect(page, server)["consoleCostRatio"] < QUIET


PAGE_ERRORS = """
window.touched = [];
function boom() { throw new TypeError('from the page') }
setTimeout(boom);
setTimeout(() => { throw 'a string' });
Promise.reject(new RangeError('rejected'));
const trapped = new Error('trapped');
for (const key of ['stack', 'message', 'name'])
    Object.defineProperty(trapped, key, { get() { touched.push('own ' + key); return key } });
setTimeout(() => { throw trapped });
const proxied = new Error('proxied');
Object.setPrototypeOf(proxied, new Proxy(Error.prototype, {
    get(target, key, receiver) { touched.push('get ' + String(key)); return Reflect.get(target, key, receiver) },
    getOwnPropertyDescriptor(target, key) { touched.push('descriptor ' + String(key)); return Reflect.getOwnPropertyDescriptor(target, key) },
    getPrototypeOf(target) { touched.push('prototype'); return Reflect.getPrototypeOf(target) },
}));
setTimeout(() => { throw proxied });
Object.defineProperty(ErrorEvent.prototype, 'error', { get() { touched.push('ErrorEvent.error'); return null }, configurable: true });
"""


def run_page_errors(page, server):
    page.goto(f"{server}/pages/detect.html")
    page.evaluate("(source) => { const script = document.createElement('script'); script.textContent = source; document.body.append(script); }",
                  PAGE_ERRORS, isolated_context=False)


def test_page_errors_like_playwright(context, server):
    """Errors as stock Playwright reports them, without calling code of the page."""
    # What the engine itself calls to report an uncaught exception (Firefox reads name and message
    # of the error), without any listener.
    quiet = context.new_page()
    run_page_errors(quiet, server)
    quiet.wait_for_timeout(500)
    engine = quiet.evaluate("window.touched", isolated_context=False)
    page = context.new_page()
    errors = []
    page.on("pageerror", errors.append)
    run_page_errors(page, server)
    wait_until(page, lambda: len(errors) == 5)
    page.wait_for_timeout(200)
    assert page.evaluate("window.touched", isolated_context=False) == engine
    by_message = {e.message: e for e in errors}
    assert by_message["from the page"].name == "TypeError"
    assert "a string" in by_message
    assert "proxied" in by_message
    if context.browser.browser_type.name == "webkit":
        assert by_message["from the page"].stack.startswith("TypeError: from the page\n    at boom (")
        assert by_message["RangeError: rejected"].name == "Unhandled Promise Rejection"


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


@pytest.mark.parametrize("name", ["firefox", "webkit"])
def test_install_left_as_it_is(playwright, name):
    """The driver launches a copy of hard links next to the install, with its own patched file."""
    if name == "webkit" and os.name != "nt":
        pytest.skip("Playwright.exe is patched on Windows only")
    executable = getattr(playwright, name).executable_path
    revision = os.path.dirname(executable)
    while not revision.rsplit(os.sep, 1)[-1].startswith(name + "-"):
        revision = os.path.dirname(revision)
    browser = getattr(playwright, name).launch(headless=True)
    browser.close()
    copies = [entry for entry in os.listdir(revision) if entry.startswith("stealthwright-")]
    assert len(copies) == 1
    copy = os.path.join(revision, copies[0])
    assert os.path.exists(os.path.join(copy, ".stealthwright"))
    if name == "firefox":
        install = os.path.dirname(executable)
        shared, patched = ("xul.dll" if os.name == "nt" else "application.ini"), "omni.ja"
    else:
        install, shared, patched = revision, "WebKit2.dll", "Playwright.exe"
    assert os.path.samefile(os.path.join(install, shared), os.path.join(copy, shared))
    assert not os.path.samefile(os.path.join(install, patched), os.path.join(copy, patched))
    if name == "firefox":
        with open(os.path.join(install, "playwright.cfg"), encoding="utf-8") as file:
            original = file.read()
        with open(os.path.join(copy, "playwright.cfg"), encoding="utf-8") as file:
            config = file.read()
        assert '"dom.disable_open_during_load"' in original
        assert '"dom.disable_open_during_load"' not in config
        assert '"focusmanager.testmode"' in config


PAGE_LIMITS = """<title>limits</title><script>
window.__limits = (async () => {
    const popup = window.open('about:blank');
    if (popup)
        popup.close();
    let calls = 0;
    for (let i = 0; i < 400; i++) {
        try {
            history.replaceState(null, '', '#' + i);
        } catch {
            break;
        }
        calls++;
    }
    let lock;
    try {
        await screen.orientation.lock('landscape');
        lock = 'locked';
    } catch (error) {
        lock = error.name;
    }
    return { popup: !!popup, calls, hash: location.hash, lock };
})();
</script>"""


def test_limits_of_a_browser(context, other):
    """Popups without a click, a flood of navigations and orientation locks: as in a browser."""
    page = context.new_page()
    page.route("https://site.test/**", lambda route: route.fulfill(body=PAGE_LIMITS, content_type="text/html"))
    page.goto("https://site.test/")
    limits = page.evaluate("window.__limits", isolated_context=False)
    # Beyond the limit, Firefox ignores the calls and WebKit throws.
    assert limits["hash"] != "#399"
    if other.browser_type.name == "firefox":
        assert limits["hash"] == "#199"
        assert limits["popup"] is False
        assert len(context.pages) == 1
        # Out of fullscreen, as in Firefox (its permission check comes first).
        assert limits["lock"] == "SecurityError"
    # Playwright's evaluate is a user gesture: it still opens popups.
    with page.expect_popup() as popup:
        page.evaluate("window.open('about:blank')", isolated_context=False)
    popup.value.close()


def test_no_default_viewport_headless(other):
    """Headless, a context without a viewport uses the window, as Chromium does: the pages are not
    Playwright's 1280x720 on a screen of the same size (rebrowser-bot-detector: viewport)."""
    if not HEADLESS:
        pytest.skip("the window takes the viewport only in headless")
    context = other.new_context()
    try:
        page = context.new_page()
        page.route("https://site.test/**", lambda route: route.fulfill(body="<title>t</title>", content_type="text/html"))
        page.goto("https://site.test/")
        size = page.evaluate("[innerWidth, innerHeight, screen.width, screen.height]", isolated_context=False)
    finally:
        context.close()
    assert size[:2] != [1280, 720]
    # The content never exceeds the screen; on most engines it is smaller (the window chrome),
    # but headless WebKit on Linux fills a 1024x768 screen.
    assert 0 < size[0] <= size[2] and 0 < size[1] <= size[3]
