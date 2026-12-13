"""stealthwright.fingerprint: browserforge's fingerprint, true to the machine, applied with switches and CDP only."""

import os
import re
import sys

import pytest

from conftest import CHANNEL, HEADLESS, LINUX

pytest.importorskip("apify_fingerprint_datapoints")

from stealthwright import fingerprint  # noqa: E402
from stealthwright._browserforge.fingerprints import ScreenFingerprint  # noqa: E402

PAGE_STATE = """async () => {
  const worker = new Worker(URL.createObjectURL(new Blob(['postMessage([navigator.hardwareConcurrency, navigator.languages, Intl.DateTimeFormat().resolvedOptions().locale, Intl.DateTimeFormat().resolvedOptions().timeZone])'])));
  const [workerCores, workerLanguages, workerLocale, workerTimezone] = await new Promise((resolve) => worker.onmessage = (e) => resolve(e.data));
  return {
    screen: [screen.width, screen.height, screen.availWidth, screen.availHeight, screen.availLeft, screen.availTop],
    ratio: devicePixelRatio, window: [outerWidth, outerHeight, screenX, screenY],
    cores: navigator.hardwareConcurrency, languages: navigator.languages, locale: Intl.DateTimeFormat().resolvedOptions().locale,
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone, offset: new Date(2026, 0, 1).getTimezoneOffset(),
    workerCores, workerLanguages, workerLocale, workerTimezone, userAgent: navigator.userAgent,
  };
}"""

TIMEZONE = "America/New_York"


@pytest.fixture(scope="module")
def real():
    return fingerprint.machine(CHANNEL)


@pytest.fixture(scope="module")
def fp():
    # A screen with a pixel ratio, a window smaller than the screen, a core count and a timezone
    # unlike this machine's.
    fp = fingerprint.generate(locale="de-DE", timezone=TIMEZONE, channel=CHANNEL)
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


def test_machine(real, page, server):
    """The probe reads what the browser really shows."""
    assert "Chrome/" in real.user_agent and "Headless" not in real.user_agent
    # Chrome leaves platformVersion empty on Linux.
    assert real.user_agent_data["fullVersionList"] and (real.user_agent_data["platformVersion"] or LINUX)
    assert not any("Headless" in brand["brand"] for brand in real.user_agent_data["brands"])
    assert real.headers["User-Agent"] == real.user_agent
    assert real.headers["Accept"].startswith("text/html")
    assert '"Windows"' in real.headers["sec-ch-ua-platform"] or sys.platform != "win32"
    assert real.hardware_concurrency == os.cpu_count()
    assert real.webgl_renderer and real.device_memory
    page.goto(f"{server}/pages/events.html")
    assert page.evaluate("navigator.userAgent") == real.user_agent
    if sys.platform == "win32":
        assert real.screen and real.screen["width"] > 0 and 1 <= real.screen["devicePixelRatio"] <= 4


def test_generate_is_true_to_the_machine(real):
    for headless in (True, False):
        fp = fingerprint.generate(headless=headless, channel=CHANNEL)
        assert fp.navigator.userAgent == real.user_agent
        assert fp.navigator.userAgentData == real.user_agent_data
        assert fp.navigator.platform == real.platform
        assert fp.navigator.deviceMemory == real.device_memory
        assert fp.videoCard.renderer == real.webgl_renderer and fp.videoCard.vendor == real.webgl_vendor
        assert fp.fonts == real.fonts
        assert fp.navigator.languages == real.languages
        assert fp.timezone == real.timezone
        assert fp.headers["User-Agent"] == real.user_agent
        assert fp.headers["sec-ch-ua"] == real.headers["sec-ch-ua"]
        assert fp.headers["Accept-Language"] == fingerprint.accept_language(real.languages)
        assert fp.headers["Sec-Fetch-Mode"] == "navigate" and fp.headers["Sec-Fetch-Dest"] == "document"
        assert fp.headless is headless
        if not headless and real.screen:
            s = fp.screen
            assert {name: getattr(s, name) for name in real.screen} == real.screen
            assert s.outerWidth <= s.availWidth and s.outerHeight <= s.availHeight


def test_chrome_languages():
    assert fingerprint.chrome_languages("fr-FR") == ["fr-FR", "fr", "en-US", "en"]
    assert fingerprint.chrome_languages("en_GB") == ["en-GB", "en"]
    assert fingerprint.chrome_languages("en") == ["en"]
    assert fingerprint.accept_language(["de-DE", "de", "en-US", "en"]) == "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7"


def test_generate_with_proxy_takes_its_location(monkeypatch):
    seen = {}

    def locate(proxy, **kwargs):
        seen["proxy"] = proxy
        seen["token"] = kwargs.get("token")
        seen["maxmind"] = kwargs.get("maxmind"), kwargs.get("maxmind_host")
        return fingerprint.Location(ip="203.0.113.7", country="JP", timezone="Asia/Tokyo", languages=["ja-JP", "ja", "en-US", "en"])

    monkeypatch.setattr(fingerprint, "locate", locate)
    fp = fingerprint.generate(proxy="http://proxy.test:8080", channel=CHANNEL)
    assert seen["proxy"] == "http://proxy.test:8080" and seen["token"] is None
    assert fp.timezone == "Asia/Tokyo" and fp.navigator.languages == ["ja-JP", "ja", "en-US", "en"]
    fingerprint.generate(proxy="http://proxy.test:8080", ipinfo_token="tok", channel=CHANNEL)
    assert seen["token"] == "tok" and seen["maxmind"] == (None, None)
    fingerprint.generate(proxy="http://proxy.test:8080", maxmind=(42, "key"), maxmind_host="geoip.maxmind.com", channel=CHANNEL)
    assert seen["maxmind"] == ((42, "key"), "geoip.maxmind.com")
    fp = fingerprint.generate(proxy="http://proxy.test:8080", locale="it-IT", timezone="Europe/Rome", channel=CHANNEL)
    assert fp.timezone == "Europe/Rome" and fp.navigator.language == "it-IT"


@pytest.mark.skipif(os.environ.get("STEALTHWRIGHT_TEST_NETWORK") != "1", reason="asks an IP lookup service")
def test_locate():
    location = fingerprint.locate(channel=CHANNEL)
    assert location.ip and location.timezone and "/" in location.timezone


def test_launch_args(fp):
    args = fingerprint.launch_args(fp, headless=True)
    assert args == [
        "--lang=de-DE", "--accept-lang=de-DE,de,en-US,en", "--stealthwright-hardware-concurrency=6",
        f"--stealthwright-timezone={TIMEZONE}",
        "--screen-info={0,0 1920x1080 devicePixelRatio=1.5 workAreaBottom=72}",
        "--window-position=40,0", "--window-size=1000,600",
    ]
    assert fingerprint.launch_args(fp, headless=False) == args[:4] + args[5:]
    options = fingerprint.launch_options(fp, headless=False, args=["--x"], channel="chrome")
    assert options == {"channel": "chrome", "headless": False, "args": [*args[:4], *args[5:], "--x"]}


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
    assert state["timezone"] == state["workerTimezone"] == TIMEZONE
    assert state["offset"] == 300
    assert "Headless" not in state["userAgent"]
    if HEADLESS:
        assert state["screen"] == [1280, 720, 1280, 672, 0, 0]
        assert state["ratio"] == 1.5
        assert state["window"] == [1000, 600, 40, 0]
    else:
        assert state["window"][:2] == [1000, 600]


def test_navigation_headers(page, server, fp, real):
    with page.expect_request(re.compile(r"events\.html")) as request:
        page.goto(f"{server}/pages/events.html")
    headers = request.value.all_headers()
    assert headers["accept-language"] == fp.headers["Accept-Language"] == "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7"
    assert headers["user-agent"] == fp.headers["User-Agent"]
    assert headers["sec-ch-ua"] == fp.headers["sec-ch-ua"]
    assert headers["accept"] == fp.headers["Accept"]


def test_context_timezone_wins(browser, server):
    context = browser.new_context(timezone_id="Asia/Tokyo")
    try:
        page = context.new_page()
        page.goto(f"{server}/pages/events.html")
        assert page.evaluate("Intl.DateTimeFormat().resolvedOptions().timeZone") == "Asia/Tokyo"
    finally:
        context.close()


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
    assert worker.evaluate("self.startTimezone") == TIMEZONE


def test_shared_worker(page, server, real):
    """Playwright lets shared workers go: they get the overrides of the pages before their first script."""
    page.goto(f"{server}/pages/fp-shared.html")
    state = page.evaluate("window.sharedState", isolated_context=False)
    assert state["cores"] == 6
    assert state["timezone"] == TIMEZONE and state["offset"] == 300
    assert state["languages"] == ["de-DE", "de", "en-US", "en"]
    assert state["userAgent"] == real.user_agent
    assert (state["hints"]["platformVersion"] or LINUX) and state["hints"]["fullVersionList"]
    assert not any("Headless" in brand["brand"] for brand in state["hints"]["brands"])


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
        assert page.evaluate("[navigator.hardwareConcurrency, navigator.language, Intl.DateTimeFormat().resolvedOptions().timeZone]") == [6, "de-DE", TIMEZONE]
        if HEADLESS:
            assert page.evaluate("[screen.width, devicePixelRatio, outerWidth]") == [1280, 1.5, 1000]
    finally:
        context.close()
