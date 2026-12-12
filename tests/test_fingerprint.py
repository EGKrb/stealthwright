"""stealthwright.fingerprint: browserforge's fingerprint, applied with switches and CDP only."""

import json
import os
import re
import sys

import pytest

from conftest import CHANNEL, HEADLESS

pytest.importorskip("apify_fingerprint_datapoints")

from stealthwright import fingerprint  # noqa: E402
from stealthwright._browserforge.fingerprints import ScreenFingerprint  # noqa: E402

PAGE_STATE = """async () => {
  const worker = new Worker(URL.createObjectURL(new Blob(['postMessage([navigator.hardwareConcurrency, navigator.languages, Intl.DateTimeFormat().resolvedOptions().locale])'])));
  const [workerCores, workerLanguages, workerLocale] = await new Promise((resolve) => worker.onmessage = (e) => resolve(e.data));
  return {
    screen: [screen.width, screen.height, screen.availWidth, screen.availHeight, screen.availLeft, screen.availTop],
    ratio: devicePixelRatio, window: [outerWidth, outerHeight, screenX, screenY],
    cores: navigator.hardwareConcurrency, languages: navigator.languages, locale: Intl.DateTimeFormat().resolvedOptions().locale,
    workerCores, workerLanguages, workerLocale, userAgent: navigator.userAgent,
  };
}"""


@pytest.fixture(scope="module")
def fp():
    # A screen of the usual Windows laptop, with a pixel ratio, a window smaller than the screen
    # and a core count unlike most machines.
    fp = fingerprint.generate(locale="de-DE")
    fp.screen = ScreenFingerprint(**{**fp.screen.__dict__, "width": 1280, "height": 720, "availWidth": 1280, "availHeight": 672,
                                     "availLeft": 0, "availTop": 0, "devicePixelRatio": 1.5, "outerWidth": 1000,
                                     "outerHeight": 600, "screenX": 40, "colorDepth": 24})
    fp.navigator.hardwareConcurrency = 6
    return fp


@pytest.fixture(scope="module")
def browser(fp, stealth):
    browser = stealth.browser_type.launch(**fingerprint.launch_options(fp, headless=HEADLESS, channel=CHANNEL))
    yield browser
    browser.close()


@pytest.fixture
def page(browser):
    context = browser.new_context(no_viewport=True)
    page = context.new_page()
    yield page
    context.close()


def test_generate_is_chrome_on_this_os():
    fp = fingerprint.generate()
    os_name = {"win32": "Windows", "darwin": "Mac OS X"}.get(sys.platform, "Linux")
    assert "Chrome/" in fp.navigator.userAgent and os_name in fp.navigator.userAgent
    assert "Mobile" not in fp.navigator.userAgent
    assert fp.navigator.languages == fingerprint.host_languages()
    assert all(language == language.strip() for language in fp.navigator.languages)


def test_chrome_languages():
    assert fingerprint.chrome_languages("fr-FR") == ["fr-FR", "fr", "en-US", "en"]
    assert fingerprint.chrome_languages("en_GB") == ["en-GB", "en"]
    assert fingerprint.chrome_languages("en") == ["en"]


def test_launch_args(fp):
    args = fingerprint.launch_args(fp, headless=True)
    assert args == [
        "--lang=de-DE", "--accept-lang=de-DE,de,en-US,en", "--stealthwright-hardware-concurrency=6",
        "--screen-info={0,0 1920x1080 devicePixelRatio=1.5 workAreaBottom=72}",
        "--window-position=40,0", "--window-size=1000,600",
    ]
    assert fingerprint.launch_args(fp, headless=False) == args[:3]
    options = fingerprint.launch_options(fp, headless=False, args=["--x"], channel="chrome")
    assert options == {"channel": "chrome", "headless": False, "args": [*args[:3], "--x"]}


def test_dumps_loads(fp):
    again = fingerprint.loads(fp.dumps())
    assert again == fp
    assert fingerprint.launch_args(again) == fingerprint.launch_args(fp)


def test_applied_in_pages_and_workers(page, server):
    page.goto(f"{server}/pages/events.html")
    state = page.evaluate(PAGE_STATE)
    assert state["cores"] == state["workerCores"] == 6
    assert state["languages"] == state["workerLanguages"] == ["de-DE", "de", "en-US", "en"]
    # Chrome's display language: de, as in a German Chrome.
    assert state["locale"] == state["workerLocale"] == "de"
    assert "Headless" not in state["userAgent"]
    if HEADLESS:
        assert state["screen"] == [1280, 720, 1280, 672, 0, 0]
        assert state["ratio"] == 1.5
        assert state["window"] == [1000, 600, 40, 0]


def test_accept_language_header(page, server):
    with page.expect_request(re.compile(r"events\.html")) as request:
        page.goto(f"{server}/pages/events.html")
    assert request.value.all_headers()["accept-language"] == "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7"


def test_cores_from_document_start(page, server):
    """The override is in place before the first script of a document, popups and frames included."""
    page.context.route("**/start.html", lambda route: route.fulfill(
        content_type="text/html",
        body="<script>document.title = navigator.hardwareConcurrency</script><iframe srcdoc='<script>parent.document.body.dataset.frame = navigator.hardwareConcurrency</script>'></iframe>"))
    page.goto(f"{server}/start.html")
    assert page.title() == "6"
    assert page.locator("body").get_attribute("data-frame") == "6"
    with page.expect_popup() as popup:
        page.evaluate("window.open('/start.html')")
    popup.value.wait_for_load_state()
    assert popup.value.title() == "6"


def test_service_worker(page, server):
    with page.context.expect_event("serviceworker") as worker_info:
        page.goto(f"{server}/pages/fp-sw.html")
    worker = worker_info.value
    assert worker.evaluate("[self.startCores, navigator.hardwareConcurrency]") == [6, 6]
    assert worker.evaluate("self.startLanguages") == ["de-DE", "de", "en-US", "en"]


def test_switch_not_on_command_line(page):
    page.goto("chrome://version")
    command_line = page.inner_text("#command_line")
    assert "stealthwright" not in command_line
    assert "--lang=de-DE" in command_line


def test_real_cores_without_fingerprint(stealth):
    page = stealth.new_page()
    try:
        page.goto("about:blank")
        assert page.evaluate("navigator.hardwareConcurrency") == os.cpu_count()
    finally:
        page.close()


def test_persistent_context(fp, stealth, tmp_path):
    context = stealth.browser_type.launch_persistent_context(
        tmp_path / "profile", no_viewport=True, **fingerprint.launch_options(fp, headless=HEADLESS, channel=CHANNEL))
    try:
        page = context.pages[0] if context.pages else context.new_page()
        page.goto("about:blank")
        assert page.evaluate("[navigator.hardwareConcurrency, navigator.language]") == [6, "de-DE"]
        if HEADLESS:
            assert page.evaluate("[screen.width, devicePixelRatio, outerWidth]") == [1280, 1.5, 1000]
    finally:
        context.close()
