import functools
import http.server
import os
import sys
import threading
from pathlib import Path

import pytest

PAGES = Path(__file__).parent

CHANNEL = os.environ.get("STEALTHWRIGHT_TEST_CHANNEL", "chrome")
HEADLESS = os.environ.get("STEALTHWRIGHT_TEST_HEADED") != "1"
LINUX = sys.platform.startswith("linux")


EXIT_WATCHDOG = float(os.environ.get("STEALTHWRIGHT_TEST_EXIT_WATCHDOG", "120"))


def pytest_unconfigure(config):
    """pytest-timeout watches the tests, not the end of Python after them, which waits for the threads
    still running (those of a ThreadPoolExecutor too): if it takes longer than EXIT_WATCHDOG seconds,
    the stacks of all threads are written and the process ends, instead of hanging for good."""
    if EXIT_WATCHDOG > 0:
        import faulthandler

        faulthandler.dump_traceback_later(EXIT_WATCHDOG, exit=True, file=sys.__stderr__)


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


@pytest.fixture(scope="session")
def server():
    handler = functools.partial(QuietHandler, directory=str(PAGES))
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


@pytest.fixture(scope="session")
def playwright():
    from stealthwright.sync_api import sync_playwright

    with sync_playwright() as p:
        yield p


@pytest.fixture(scope="session")
def stealth(playwright):
    browser = playwright.chromium.launch(channel=CHANNEL, headless=HEADLESS)
    yield browser
    browser.close()


@pytest.fixture
def page(stealth):
    context = stealth.new_context()
    page = context.new_page()
    yield page
    context.close()
