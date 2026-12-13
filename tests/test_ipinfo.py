"""stealthwright.ipinfo: IPinfo's library, vendored, and fingerprint.locate() with an IPinfo token."""

import base64
import http.server
import json
import os
import threading

import pytest

pytest.importorskip("requests")
pytest.importorskip("cachetools")
pytest.importorskip("aiohttp")

from stealthwright import fingerprint, ipinfo  # noqa: E402
from stealthwright.ipinfo import handler as ipinfo_handler  # noqa: E402

ANSWER = {"ip": "203.0.113.9", "city": "Tokyo", "country": "JP", "timezone": "Asia/Tokyo", "loc": "35.6895,139.6917"}


@pytest.fixture
def fake_api(monkeypatch):
    """A local server that is both the proxy and IPinfo's API: through an HTTP proxy, requests
    sends it the absolute URL of http://ipinfo.test (the API URL, redirected there)."""
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append({"path": self.path, "authorization": self.headers.get("authorization"),
                         "proxy": self.headers.get("proxy-authorization"), "agent": self.headers.get("user-agent")})
            body = json.dumps(ANSWER).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(ipinfo_handler, "API_URL", "http://ipinfo.test")
    monkeypatch.delenv("IPINFO_TOKEN", raising=False)
    # No browser: the token makes locate() ask the API directly.
    monkeypatch.setattr(fingerprint, "_in_thread", lambda work: pytest.fail("locate() launched a browser"))
    yield f"http://127.0.0.1:{server.server_address[1]}", seen
    server.shutdown()


def test_vendored_library():
    """The package is IPinfo's own, inside stealthwright, with its handlers."""
    from stealthwright.ipinfo.version import __version__

    assert __version__ == "5.6.0"
    assert os.path.dirname(ipinfo.__file__).endswith(os.path.join("stealthwright", "ipinfo"))
    assert isinstance(ipinfo.getHandler("token"), ipinfo.Handler)
    assert os.path.exists(os.path.join(os.path.dirname(ipinfo.__file__), "LICENSE"))


def test_locate_with_a_token_through_the_proxy(fake_api):
    proxy, seen = fake_api
    location = fingerprint.locate({"server": proxy, "username": "user", "password": "p@ss:w"}, token="tok123")
    assert location == fingerprint.Location(ip="203.0.113.9", country="JP", timezone="Asia/Tokyo",
                                            languages=fingerprint.chrome_languages("ja-JP"))
    assert len(seen) == 1
    assert seen[0]["path"] == "http://ipinfo.test/"
    assert seen[0]["authorization"] == "Bearer tok123"
    assert seen[0]["proxy"] == "Basic " + base64.b64encode(b"user:p@ss:w").decode()
    assert seen[0]["agent"].startswith("IPinfoClient/Python")


def test_locate_with_the_token_of_the_environment(fake_api, monkeypatch):
    proxy, seen = fake_api
    monkeypatch.setenv("IPINFO_TOKEN", "from-env")
    assert fingerprint.locate(proxy).timezone == "Asia/Tokyo"
    assert seen[0]["authorization"] == "Bearer from-env" and seen[0]["proxy"] is None


def test_proxy_for_requests():
    """A launch() proxy as requests wants it: scheme, credentials, remote DNS for SOCKS5."""
    convert = fingerprint._requests_proxy
    assert convert({"server": "proxy.test:8080"}) == "http://proxy.test:8080"
    assert convert({"server": "https://proxy.test:443"}) == "https://proxy.test:443"
    assert convert({"server": "socks5://proxy.test:1080"}) == "socks5h://proxy.test:1080"
    assert convert({"server": "http://proxy.test:8080", "username": "a b", "password": "c/d@e"}) == "http://a%20b:c%2Fd%40e@proxy.test:8080"
    assert convert({"server": "http://proxy.test:8080", "username": "only"}) == "http://only@proxy.test:8080"


@pytest.mark.skipif(os.environ.get("STEALTHWRIGHT_TEST_NETWORK") != "1" or not os.environ.get("IPINFO_TOKEN"),
                    reason="asks IPinfo's API with an IPINFO_TOKEN")
def test_locate_with_ipinfo():
    location = fingerprint.locate()
    assert location.ip and location.country and "/" in location.timezone
