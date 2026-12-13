"""stealthwright.geoip2: MaxMind's GeoIP2 library, vendored, and fingerprint.locate() with a MaxMind
account."""

import base64
import http.server
import json
import os
import sys
import threading

import pytest

pytest.importorskip("requests")
pytest.importorskip("aiohttp")
pytest.importorskip("maxminddb")

from stealthwright import fingerprint, geoip2  # noqa: E402
from stealthwright.geoip2 import database, models, webservice  # noqa: E402

ANSWER = {
    "city": {"geoname_id": 1850147, "names": {"en": "Tokyo"}},
    "country": {"geoname_id": 1861060, "iso_code": "JP", "names": {"en": "Japan"}},
    "location": {"latitude": 35.6895, "longitude": 139.6917, "time_zone": "Asia/Tokyo", "accuracy_radius": 20},
    "traits": {"ip_address": "203.0.113.9", "network": "203.0.113.0/24"},
}
CONTENT_TYPE = "application/vnd.maxmind.com-city+json; charset=UTF-8; version=2.1"


def basic(user, password):
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


@pytest.fixture
def fake_api(monkeypatch):
    """A local server that is both the proxy and MaxMind's web service. The client only speaks HTTPS
    (through a CONNECT tunnel); here it asks over plain HTTP, through the same proxy, so that the
    server sees the request: requests sends it the absolute URL."""
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append({"path": self.path, "authorization": self.headers.get("authorization"),
                         "proxy": self.headers.get("proxy-authorization"), "agent": self.headers.get("user-agent")})
            body = json.dumps(ANSWER).encode()
            self.send_response(200)
            self.send_header("Content-Type", CONTENT_TYPE)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    init = webservice.Client.__init__

    def plain_http(self, *args, **kwargs):
        init(self, *args, **kwargs)
        self._base_uri = self._base_uri.replace("https://", "http://")
        if self._proxies:
            self._proxies = {"http": self._proxies["https"]}

    monkeypatch.setattr(webservice.Client, "__init__", plain_http)
    for name in ("IPINFO_TOKEN", "MAXMIND_ACCOUNT_ID", "MAXMIND_LICENSE_KEY", "MAXMIND_HOST"):
        monkeypatch.delenv(name, raising=False)
    # No browser: the account makes locate() ask the web service directly.
    monkeypatch.setattr(fingerprint, "_in_thread", lambda work: pytest.fail("locate() launched a browser"))
    yield f"http://127.0.0.1:{server.server_address[1]}", seen
    server.shutdown()


def test_vendored_library():
    """The package is MaxMind's own, inside stealthwright: its modules use it, not a geoip2 of
    site-packages, and its version is set without installed metadata."""
    assert geoip2.__version__ == "5.4.0"
    assert os.path.dirname(geoip2.__file__).endswith(os.path.join("stealthwright", "geoip2"))
    assert os.path.exists(os.path.join(os.path.dirname(geoip2.__file__), "LICENSE"))
    assert webservice.geoip2 is geoip2 and database.geoip2 is geoip2
    assert webservice.geoip2.models is models and models.geoip2.records.__name__ == "stealthwright.geoip2.records"
    assert "geoip2" not in sys.modules
    client = webservice.Client(42, "key", host="geolite.info")
    assert client._base_uri == "https://geolite.info/geoip/v2.1"
    assert client._session.headers["User-Agent"].startswith("GeoIP2-Python-Client/5.4.0 ")
    city = models.City(["en"], **ANSWER)
    assert city.city.name == "Tokyo" and city.location.time_zone == "Asia/Tokyo"


def test_locate_with_an_account_through_the_proxy(fake_api):
    proxy, seen = fake_api
    location = fingerprint.locate({"server": proxy, "username": "user", "password": "p@ss:w"}, maxmind=(1234, "secret"))
    assert location == fingerprint.Location(ip="203.0.113.9", country="JP", timezone="Asia/Tokyo",
                                            languages=fingerprint.chrome_languages("ja-JP"))
    assert len(seen) == 1
    assert seen[0]["path"] == "http://geolite.info/geoip/v2.1/city/me"
    assert seen[0]["authorization"] == basic("1234", "secret")
    assert seen[0]["proxy"] == basic("user", "p@ss:w")
    assert seen[0]["agent"].startswith("GeoIP2-Python-Client/5.4.0 ")


def test_locate_with_the_account_of_the_environment(fake_api, monkeypatch):
    proxy, seen = fake_api
    monkeypatch.setenv("MAXMIND_ACCOUNT_ID", "77")
    monkeypatch.setenv("MAXMIND_LICENSE_KEY", "env-key")
    monkeypatch.setenv("MAXMIND_HOST", "geoip.maxmind.com")
    assert fingerprint.locate(proxy).timezone == "Asia/Tokyo"
    assert seen[0]["path"] == "http://geoip.maxmind.com/geoip/v2.1/city/me"
    assert seen[0]["authorization"] == basic("77", "env-key") and seen[0]["proxy"] is None
    # maxmind_host comes before MAXMIND_HOST.
    fingerprint.locate(proxy, maxmind_host="geolite.info")
    assert seen[1]["path"] == "http://geolite.info/geoip/v2.1/city/me"


def test_ipinfo_comes_first(fake_api, monkeypatch):
    """A token or account given as argument before the environment, IPinfo before MaxMind."""
    proxy, _ = fake_api
    calls = []
    monkeypatch.setattr(fingerprint, "_locate_ipinfo", lambda proxy, token, timeout: calls.append(("ipinfo", token)))
    monkeypatch.setattr(fingerprint, "_locate_maxmind", lambda proxy, account, host, timeout: calls.append(("maxmind", account, host)))
    monkeypatch.setenv("IPINFO_TOKEN", "env-token")
    fingerprint.locate(proxy, maxmind=(1, "k"))
    fingerprint.locate(proxy, token="tok", maxmind=(1, "k"))
    fingerprint.locate(proxy)
    monkeypatch.delenv("IPINFO_TOKEN")
    monkeypatch.setenv("MAXMIND_ACCOUNT_ID", "2")
    monkeypatch.setenv("MAXMIND_LICENSE_KEY", "k2")
    fingerprint.locate(proxy)
    assert calls == [("maxmind", (1, "k"), "geolite.info"), ("ipinfo", "tok"), ("ipinfo", "env-token"),
                     ("maxmind", ("2", "k2"), "geolite.info")]


def test_the_web_service_is_asked_through_the_proxy(monkeypatch):
    """Over HTTPS, as for real: the client opens a CONNECT tunnel to the web service through the
    proxy, with the proxy's credentials (here the proxy refuses it)."""
    seen = []

    class Proxy(http.server.BaseHTTPRequestHandler):
        def do_CONNECT(self):
            seen.append({"target": self.path, "proxy": self.headers.get("proxy-authorization")})
            self.send_response(403)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(fingerprint, "_in_thread", lambda work: pytest.fail("locate() launched a browser"))
    try:
        with pytest.raises(Exception, match="403"):
            fingerprint.locate({"server": f"127.0.0.1:{server.server_address[1]}", "username": "u", "password": "p"},
                               maxmind=(1, "k"), timeout=10)
    finally:
        server.shutdown()
    assert seen == [{"target": "geolite.info:443", "proxy": basic("u", "p")}]


@pytest.mark.skipif(os.environ.get("STEALTHWRIGHT_TEST_NETWORK") != "1"
                    or not (os.environ.get("MAXMIND_ACCOUNT_ID") and os.environ.get("MAXMIND_LICENSE_KEY")),
                    reason="asks MaxMind's web service with MAXMIND_ACCOUNT_ID and MAXMIND_LICENSE_KEY")
def test_locate_with_maxmind(monkeypatch):
    monkeypatch.delenv("IPINFO_TOKEN", raising=False)
    location = fingerprint.locate()
    assert location.ip and location.country and "/" in location.timezone
