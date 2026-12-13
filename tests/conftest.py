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
