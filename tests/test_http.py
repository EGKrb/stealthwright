"""stealthwright.http: curl_cffi requests with the browser's TLS fingerprint, headers and cookies."""

import asyncio
import concurrent.futures
import gzip
import http.server
import json
import os
import re
import socket
import ssl
import threading
import time
from urllib.parse import parse_qs, urlsplit

import pytest

from conftest import CHANNEL, HEADLESS, LINUX

pytest.importorskip("curl_cffi")

from curl_cffi.requests import impersonate as curl_impersonate  # noqa: E402

from stealthwright import http as swhttp  # noqa: E402


class EchoHandler(http.server.BaseHTTPRequestHandler):
    """/echo: the request as JSON; /set, /delete: cookies; /redirect: a redirect; /page: HTML;
    /cached: the request and a count, with ?cc= Cache-Control, ?etag=, ?modified=, ?vary=, ?altsvc=,
    ?pad= random padding characters, ?gzip=1 gzip encoding."""

    protocol_version = "HTTP/1.1"
    hits = {}

    def _reply(self, status=200, body=b"", headers=()):
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self):
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode() if length else ""
        if url.path == "/echo":
            payload = {"method": self.command, "headers": list(self.headers.items()), "body": body, "path": self.path}
            self._reply(200, json.dumps(payload).encode(), [("Content-Type", "application/json")])
        elif url.path == "/set":
            cookies = [("Set-Cookie", f"{name}={value}; Path=/") for name, value in query.items()]
            self._reply(200, b"set", cookies)
        elif url.path == "/delete":
            self._reply(200, b"deleted", [("Set-Cookie", f"{query['name']}=; Path=/; Max-Age=0")])
        elif url.path == "/cached":
            key = self.command + " " + self.path
            if self.command == "GET" and query.get("etag") and self.headers.get("If-None-Match") == f'"{query["etag"]}"':
                EchoHandler.hits[key] = EchoHandler.hits.get(key, 0) + 1
                headers = [("ETag", f'"{query["etag"]}"'), ("X-Revalidated", "1")]
                if "cookie" in query:
                    headers.append(("Set-Cookie", f"{query['cookie']}=304; Path=/"))
                self._reply(304, b"", headers)
                return
            EchoHandler.hits[key] = EchoHandler.hits.get(key, 0) + 1
            headers = [("Content-Type", "application/json"), ("Date", time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime()))]
            for name, field in (("Cache-Control", "cc"), ("Vary", "vary"), ("Alt-Svc", "altsvc"), ("Last-Modified", "modified")):
                if field in query:
                    headers.append((name, query[field]))
            if "etag" in query:
                headers.append(("ETag", f'"{query["etag"]}"'))
            if "cookie" in query:
                headers.append(("Set-Cookie", f"{query['cookie']}=200; Path=/"))
            payload = {"count": EchoHandler.hits[key], "headers": list(self.headers.items())}
            if "pad" in query:
                payload["pad"] = os.urandom(int(query["pad"]) // 2 + 1).hex()[:int(query["pad"])]
            body = json.dumps(payload).encode()
            if query.get("gzip") == "1":
                body = gzip.compress(body)
                headers.append(("Content-Encoding", "gzip"))
            self._reply(200, body, headers)
        elif url.path == "/redirect":
            headers = [("Location", query["to"])]
            if "cookie" in query:
                headers.append(("Set-Cookie", f"{query['cookie']}=hop; Path=/"))
            self._reply(int(query.get("code", 302)), b"", headers)
        else:
            self._reply(200, b"<!DOCTYPE html><title>page</title>", [("Content-Type", "text/html")])

    do_GET = do_POST = do_PUT = do_HEAD = _handle

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def echo():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), EchoHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


@pytest.fixture(scope="module")
def echo_tls():
    """The echo server over TLS with HTTP/1.1 only (ALPN), as a server without HTTP/2."""
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), EchoHandler)
    certs = os.path.join(os.path.dirname(__file__), "certs")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(os.path.join(certs, "localhost.pem"), os.path.join(certs, "localhost-key.pem"))
    tls.set_alpn_protocols(["http/1.1"])
    # The handshake in the thread of the request, not in accept(): a client that connects and says
    # nothing (a socket Chrome opens ahead) would stop the server, and its shutdown() with it.
    server.socket = tls.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"https://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def hits(url):
    return EchoHandler.hits.get("GET " + url[url.index("/", 8):], 0)


@pytest.fixture
def context(stealth):
    context = stealth.new_context(no_viewport=True)
    yield context
    context.close()


def names(echoed):
    return [name.lower() for name, _ in echoed["headers"]]


def header(echoed, name):
    return next((value for key, value in echoed["headers"] if key.lower() == name), None)


def test_impersonate_target():
    targets = curl_impersonate.BrowserTypeLiteral.__args__
    desktop = [int(m.group(1)) for m in (re.fullmatch(r"chrome(\d+)a?", t) for t in targets) if m]
    target = swhttp.impersonate_target("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36")
    assert int(re.match(r"chrome(\d+)", target).group(1)) == max(v for v in desktop if v <= 158)
    assert "_macos" not in target and "android" not in target
    assert swhttp.impersonate_target("Mozilla/5.0 (Windows NT 10.0) Chrome/120.0.0.0") == "chrome120"
    mac = swhttp.impersonate_target("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36")
    assert mac == ("chrome152_macos" if "chrome152_macos" in targets else mac)


def test_sites_and_referers():
    assert swhttp.fetch_site("https://a.example.com/x", None) == "none"
    assert swhttp.fetch_site("https://a.example.com/x", "https://a.example.com/y") == "same-origin"
    assert swhttp.fetch_site("https://a.example.com/x", "https://b.example.com/y") == "same-site"
    assert swhttp.fetch_site("https://a.example.co.uk/x", "https://b.other.co.uk/") == "cross-site"
    assert swhttp.fetch_site("https://example.com/", "http://example.com/") == "cross-site"
    assert swhttp.referer_header("https://a.com/x", "https://a.com/p?q=1#f") == "https://a.com/p?q=1"
    assert swhttp.referer_header("https://b.com/x", "https://a.com/p?q=1") == "https://a.com/"
    assert swhttp.referer_header("http://b.com/x", "https://a.com/p") is None


def test_parse_set_cookie():
    cookie = swhttp.parse_set_cookie("sid=abc; Path=/; Domain=.example.com; Secure; HttpOnly; SameSite=None; Max-Age=60",
                                     "https://www.example.com/a/b")
    assert cookie["domain"] == ".example.com" and cookie["path"] == "/" and cookie["secure"] and cookie["httpOnly"]
    assert cookie["sameSite"] == "None" and cookie["expires"] > 0
    host_only = swhttp.parse_set_cookie("x=1", "https://www.example.com/a/b")
    assert host_only["domain"] == "www.example.com" and host_only["path"] == "/a" and host_only["expires"] == -1
    assert swhttp.parse_set_cookie("x=1; Domain=other.com", "https://www.example.com/") is None
    assert swhttp.parse_set_cookie("x=1; Expires=Thu, 01 Jan 1970 00:00:00 GMT", "https://e.com/")["expires"] == 0


def test_identity_is_the_browsers(context, echo):
    page = context.new_page()
    with page.expect_response(re.compile("/echo")) as response:
        page.goto(f"{echo}/echo")
    browser = response.value.json()
    with swhttp.Session(context) as session:
        sent = session.get(f"{echo}/echo").json()
    for name in ("user-agent", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "accept", "accept-language", "upgrade-insecure-requests"):
        assert header(sent, name) == header(browser, name), name
    assert "Headless" not in header(sent, "user-agent")
    assert header(sent, "sec-fetch-site") == "none"
    # Over plain http, HTTP/1.1 as Chrome: keep-alive, no Priority, no h2c upgrade.
    assert header(sent, "connection") == "keep-alive" and names(sent)[:2] == ["host", "connection"]
    assert not {"priority", "upgrade", "http2-settings"} & set(names(sent))


def test_navigation_order(context, echo):
    context.add_cookies([{"name": "a", "value": "1", "url": echo}])
    with swhttp.Session(context) as session:
        sent = session.get(f"{echo}/echo").json()
    assert [n for n in names(sent) if n not in ("host", "connection")] == [
        "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "upgrade-insecure-requests", "user-agent", "accept",
        "sec-fetch-site", "sec-fetch-mode", "sec-fetch-user", "sec-fetch-dest", "accept-encoding", "accept-language",
        "cookie"]


def test_fetch_post(context, echo):
    with swhttp.Session(context) as session:
        sent = session.post(f"{echo}/echo", json={"x": 1}, referer=f"{echo}/page").json()
    assert sent["method"] == "POST" and json.loads(sent["body"]) == {"x": 1}
    assert [n for n in names(sent) if n not in ("host", "connection")] == [
        "content-length", "sec-ch-ua-platform", "user-agent", "sec-ch-ua", "content-type", "sec-ch-ua-mobile", "accept",
        "origin", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "referer", "accept-encoding", "accept-language"]
    assert header(sent, "content-type") == "application/json" and header(sent, "origin") == echo
    assert header(sent, "sec-fetch-site") == "same-origin"
    assert header(sent, "referer") == f"{echo}/page"


def test_caller_headers(context, echo):
    with swhttp.Session(context) as session:
        sent = session.get(f"{echo}/echo", mode="fetch", headers={"X-Requested-With": "XMLHttpRequest", "Accept": "application/json"}).json()
    order = names(sent)
    assert header(sent, "accept") == "application/json"
    assert order.index("sec-ch-ua") < order.index("x-requested-with") < order.index("sec-ch-ua-mobile")


def test_bytes_body_has_no_content_type(context, echo):
    with swhttp.Session(context) as session:
        sent = session.post(f"{echo}/echo", data=b"\x00\x01").json()
        text = session.post(f"{echo}/echo", data="hello").json()
    assert header(sent, "content-type") is None
    assert header(text, "content-type") == "text/plain;charset=UTF-8"


def test_cookies_both_ways(context, echo):
    context.add_cookies([{"name": "from_browser", "value": "1", "url": echo}])
    page = context.new_page()
    page.goto(f"{echo}/page")
    with swhttp.Session(context) as session:
        assert "from_browser=1" in header(session.get(f"{echo}/echo").json(), "cookie")
        session.get(f"{echo}/set?from_session=2")
        assert page.evaluate("document.cookie").count("from_session=2") == 1
        session.get(f"{echo}/delete?name=from_browser")
        assert "from_browser" not in page.evaluate("document.cookie")
        assert header(session.get(f"{echo}/echo").json(), "cookie") == "from_session=2"


def test_redirects(context, echo):
    with swhttp.Session(context) as session:
        response = session.post(f"{echo}/redirect?code=303&cookie=hopped&to=/echo", data={"a": "1"})
        sent = response.json()
        assert sent["method"] == "GET" and "hopped=hop" in header(sent, "cookie")
        assert [r.status_code for r in response.history] == [303]
        kept = session.put(f"{echo}/redirect?code=307&to=/echo", data="body").json()
        assert kept["method"] == "PUT" and kept["body"] == "body"
        stopped = session.get(f"{echo}/redirect?to=/echo", allow_redirects=False)
        assert stopped.status_code == 302 and stopped.history == []


def test_session_without_context(context, echo):
    identity = swhttp.Session(context).identity
    with swhttp.Session(identity=identity) as session:
        session.get(f"{echo}/set?jar=1")
        assert header(session.get(f"{echo}/echo").json(), "cookie") == "jar=1"
        assert len(session.cookies) == 1
    with pytest.raises(ValueError):
        swhttp.Session()


def test_fingerprint_identity(echo):
    pytest.importorskip("apify_fingerprint_datapoints")
    from stealthwright import fingerprint

    fp = fingerprint.generate(locale="de-DE", channel=CHANNEL)
    with swhttp.Session(fingerprint=fp) as session:
        sent = session.get(f"{echo}/echo").json()
    assert header(sent, "user-agent") == fp.headers["User-Agent"]
    assert header(sent, "accept-language") == "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7"


def test_async_session(echo):
    from stealthwright.async_api import async_playwright

    async def run():
        async with async_playwright() as p:
            browser = await p.chromium.launch(channel=CHANNEL, headless=HEADLESS)
            context = await browser.new_context()
            await context.add_cookies([{"name": "a", "value": "1", "url": echo}])
            async with await swhttp.AsyncSession.create(context) as session:
                sent = (await session.get(f"{echo}/echo")).json()
                await session.get(f"{echo}/set?b=2")
            cookies = {c["name"]: c["value"] for c in await context.cookies()}
            await browser.close()
            return header(sent, "cookie"), header(sent, "user-agent"), cookies

    with concurrent.futures.ThreadPoolExecutor(1) as executor:
        cookie, user_agent, cookies = executor.submit(asyncio.run, run()).result()
    assert cookie == "a=1" and "Chrome/" in user_agent and "Headless" not in user_agent
    assert cookies == {"a": "1", "b": "2"}


def test_rate_limit(context, echo):
    """rate_limit=: so many requests by host, the others wait; the cache answers do not count."""
    from stealthwright.pyrate_limiter import Duration, Limiter, Rate

    other = echo.replace("127.0.0.1", "localhost")
    with swhttp.Session(context, rate_limit=Rate(2, Duration.SECOND)) as session:
        started = time.monotonic()
        for url in (f"{echo}/echo", f"{echo}/echo", f"{other}/echo", f"{other}/echo"):
            session.get(url, cache="no-store")
        assert time.monotonic() - started < 0.8  # two hosts, two each
        fresh = f"{echo}/cached?k=limited&cc=max-age%3D60"
        session.get(fresh)  # the third of 127.0.0.1 in the second: waits
        assert time.monotonic() - started > 0.8
        started = time.monotonic()
        assert all(session.get(fresh).from_cache for _ in range(5))
        assert time.monotonic() - started < 0.5
        limiter = session.rate_limiter
    assert limiter.bucket_factory.buckets.keys() == {"127.0.0.1", "localhost"}

    asked = []

    class Recording(Limiter):
        def try_acquire(self, name="pyrate", weight=1, blocking=True, timeout=-1):
            asked.append(name)
            return super().try_acquire(name, weight, blocking, timeout)

    with Recording(Rate(100, Duration.SECOND)) as own:
        with swhttp.Session(context, rate_limit=own) as session:
            session.get(f"{echo}/redirect?to=/echo")
            assert session.rate_limiter is own
        assert asked == ["127.0.0.1", "127.0.0.1"]  # the redirect, then its target
        assert own.try_acquire("still-open", blocking=False)  # the session leaves it open


def test_async_rate_limit(context, echo):
    from stealthwright.pyrate_limiter import Duration, Rate

    identity = swhttp.Session(context).identity

    async def run():
        async with swhttp.AsyncSession(identity=identity, rate_limit=Rate(2, Duration.SECOND)) as session:
            started = time.monotonic()
            for _ in range(3):
                await session.get(f"{echo}/echo", cache="no-store")
            return time.monotonic() - started

    with concurrent.futures.ThreadPoolExecutor(1) as executor:
        assert executor.submit(asyncio.run, run()).result() > 0.8


@pytest.mark.skipif(os.environ.get("STEALTHWRIGHT_TEST_NETWORK") != "1", reason="asks tls.peet.ws")
def test_tls_and_headers_match_the_browser(context):
    """Same JA4, HTTP/2 fingerprint and headers (names, values, order) as the browser."""

    def seen(data):
        frame = next(f for f in data["http2"]["sent_frames"] if f["frame_type"] == "HEADERS")
        headers = [h for h in frame["headers"] if not h.startswith((":", "content-length"))]
        return data["tls"]["ja4"], data["http2"]["akamai_fingerprint_hash"], headers

    context.add_cookies([{"name": "a", "value": "1", "domain": "tls.peet.ws", "path": "/"}])
    page = context.new_page()
    page.goto("https://tls.peet.ws/api/all")
    navigate = seen(json.loads(page.inner_text("body")))
    post = seen(page.evaluate("fetch('/api/all', {method: 'POST', headers: {'content-type': 'application/json'}, body: '{}'}).then(r => r.json())"))
    with swhttp.Session(context) as session:
        assert seen(session.get("https://tls.peet.ws/api/all").json()) == navigate
        session_post = seen(session.post("https://tls.peet.ws/api/all", json={}, referer="https://tls.peet.ws/api/all").json())
    assert session_post[1:] == post[1:]
    assert session_post[0] == post[0]  # resumed TLS session on both sides


def test_https_without_http2(context, echo_tls):
    """HTTPS to a server without HTTP/2: HTTP/1.1 as Chrome, Connection: keep-alive, no Priority."""
    with swhttp.Session(context, verify=False) as session:
        response = session.get(f"{echo_tls}/echo")
        sent = response.json()
        fetched = session.post(f"{echo_tls}/echo", json={}).json()
    assert response.http_version == 2
    for request in (sent, fetched):
        assert names(request)[:2] == ["host", "connection"] and header(request, "connection") == "keep-alive"
        assert "priority" not in names(request)


def test_cache_fresh_and_revalidated(context, echo):
    context.add_cookies([{"name": "a", "value": "1", "url": echo}])
    with swhttp.Session(context) as session:
        fresh = f"{echo}/cached?k=fresh&cc=max-age%3D60"
        first, second = session.get(fresh), session.get(fresh)
        assert hits(fresh) == 1 and not first.from_cache and second.from_cache
        assert second.json() == first.json() and second.status_code == 200

        stale = f"{echo}/cached?k=stale&cc=no-cache&etag=v1&modified=Wed,%2001%20Jan%202025%2000:00:00%20GMT"
        first, second = session.get(stale), session.get(stale, mode="fetch")
        assert hits(stale) == 2 and second.revalidated and second.from_cache
        assert second.status_code == 200 and second.json() == first.json()
        assert second.headers["x-revalidated"] == "1"  # the headers of the 304 are kept
        sent = session.get(f"{echo}/echo", mode="fetch", headers={"X-Probe": "1"})  # unrelated: no validator
        assert header(sent.json(), "if-none-match") is None


def test_conditional_request_order(context, echo):
    """If-None-Match then If-Modified-Since, right after Cookie, as Chrome."""
    context.add_cookies([{"name": "a", "value": "1", "url": echo}])
    url = f"{echo}/cached?k=order&cc=no-cache&etag=v2&modified=Wed,%2001%20Jan%202025%2000:00:00%20GMT"
    with swhttp.Session(context) as session:
        session.get(url)
        EchoHandler.hits.pop("GET " + url[url.index("/", 8):])
        session.cache._entries[session.cache.key(url)][0].headers["etag"] = '"other"'
        sent = session.get(url).json()  # the changed ETag makes the server answer 200 with the request
    assert names(sent)[-4:] == ["accept-language", "cookie", "if-none-match", "if-modified-since"]
    assert header(sent, "if-none-match") == '"other"'


def test_cache_modes(context, echo):
    url = f"{echo}/cached?k=modes&cc=max-age%3D60&etag=v3"
    with swhttp.Session(context) as session:
        session.get(url)
        reload = session.get(url, cache="reload", mode="fetch")
        sent = reload.json()["headers"]
        assert [n.lower() for n, _ in sent][:4] == ["host", "connection", "pragma", "cache-control"]
        assert dict(sent)["Pragma"] == "no-cache" and dict(sent)["Cache-Control"] == "no-cache"
        validated = session.get(url, cache="no-cache", mode="fetch")
        assert validated.revalidated and validated.headers["x-revalidated"] == "1"
        assert session.get(url, cache="force-cache").from_cache
        assert hits(url) == 3
        before = len(session.cache)
        session.get(f"{echo}/cached?k=nostore&cc=max-age%3D60", cache="no-store")
        assert len(session.cache) == before
        with pytest.raises(ValueError):
            session.get(url, cache="sometimes")


def test_cache_vary_invalidation_and_off(context, echo):
    url = f"{echo}/cached?k=vary&cc=max-age%3D60&vary=Accept-Language"
    with swhttp.Session(context) as session:
        session.get(url)
        assert session.get(url).from_cache
        assert not session.get(url, headers={"Accept-Language": "de"}).from_cache
        assert hits(url) == 2
        session.post(url, data="x")  # an unsafe request forgets the URL
        assert not session.get(url).from_cache
        caller = session.get(url, headers={"Cache-Control": "no-cache"})  # as Chrome: the cache is bypassed
        assert not caller.from_cache and header(caller.json(), "cache-control") == "no-cache"
    shared = swhttp.HttpCache()
    with swhttp.Session(context, cache=shared) as one, swhttp.Session(context, cache=shared) as two:
        one.get(f"{echo}/cached?k=shared&cc=max-age%3D60")
        assert two.get(f"{echo}/cached?k=shared&cc=max-age%3D60").from_cache
    with swhttp.Session(context, cache=False) as session:
        url = f"{echo}/cached?k=off&cc=max-age%3D60"
        session.get(url)
        session.get(url)
        assert hits(url) == 2 and session.cache is None


def test_alt_svc():
    assert swhttp.parse_alt_svc('h3=":443"; ma=3600, h3-29=":8443"; ma=60') == [("h3", "", 443, 3600), ("h3-29", "", 8443, 60)]
    assert swhttp.parse_alt_svc("clear") is None
    alt = swhttp.AltSvc()
    alt.update("http://a.test/", 'h3=":443"')
    assert alt.state("https://a.test/") == "tcp"  # only from https
    alt.update("https://a.test/", 'h3=":443"; ma=86400')
    assert alt.state("https://a.test/x") == "probe" and alt.state("https://b.test/") == "tcp"
    alt.working("https://a.test/", 0.05)
    assert alt.state("https://a.test/") == "h3" and alt.handshake("https://a.test/") == 0.05
    alt.update("https://a.test/", 'h3=":8443"')  # another endpoint: a new handshake first
    assert alt.state("https://a.test/") == "probe" and alt.alternative("https://a.test/") == ("a.test", 8443)
    alt.broken("https://a.test/")
    assert alt.state("https://a.test/") == "tcp" and not alt.h3("https://a.test/")
    alt.worked("https://a.test/")
    assert alt.h3("https://a.test/")
    alt.update("https://a.test/", "clear")
    assert not alt.h3("https://a.test/")

    identity = swhttp.Identity("Mozilla/5.0 Chrome/150.0.0.0", "", "?0", "", "*/*", "en")
    shared = swhttp.AltSvc()
    shared.update("https://a.test/", 'h3=":443"')
    shared.update("https://b.test/", 'h3=":8443"')
    shared.update("https://c.test/", 'h3="alt.c.test:443"')
    with swhttp.Session(identity=identity, alt_svc=shared, timeout=30) as session:
        assert session._route("https://a.test/", {}) == "probe"  # TCP now, QUIC handshake behind
        shared.working("https://a.test/", 0.05)
        assert session._route("https://a.test/", {}) == "h3"
        options = session._send_options("https://a.test/", {"User-Agent": "x"}, {}, "h3")
        assert options["http_version"] == "v3only" and options["timeout"] == pytest.approx((2.0, 28.0))
        assert session._tcp_delay("https://a.test/") == pytest.approx(0.075)
        assert session._route("https://d.test/", {}) == "tcp"
        assert session._connect_entry("https://a.test/") is None
        assert session._connect_entry("https://b.test/") == "b.test:443::8443"
        assert session._connect_entry("https://c.test/") == "c.test:443:alt.c.test:443"
    with swhttp.Session(identity=identity, alt_svc=shared, proxy="http://127.0.0.1:9") as session:
        assert session._route("https://a.test/", {}) == "tcp"  # Chrome: no QUIC behind a proxy


def test_http3_falls_back_to_tcp(context, echo_tls):
    """h3 announced without a QUIC server: the requests stay on the TCP connection, unblocked,
    while the background handshake fails; then the origin stays on TCP."""
    url = f"{echo_tls}/cached?k=h3&altsvc=h3%3D%22:{echo_tls.rsplit(':', 1)[1]}%22"
    with swhttp.Session(context, verify=False, cache=False) as session:
        session.get(url)
        assert session.alt_svc.state(url) == "probe"
        started = time.monotonic()
        second = session.get(url)
        assert time.monotonic() - started < 1 and second.http_version == 2
        session.wait()
        assert session.alt_svc.state(url) == "tcp" and session.quic
        assert session.get(url).http_version == 2


def test_http3_alternative_port(context, echo_tls):
    """An Alt-Svc on another port: the QUIC handshake goes to that port."""
    receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    receiver.bind(("127.0.0.1", 0))
    receiver.settimeout(5)
    port = receiver.getsockname()[1]
    url = f"{echo_tls}/cached?k=altport&altsvc=h3%3D%22:{port}%22"
    with swhttp.Session(context, verify=False, cache=False) as session:
        session.get(url)
        assert session.get(url).http_version == 2  # TCP, and the handshake in the background
        datagram, _ = receiver.recvfrom(65536)
        receiver.close()  # the next datagrams are refused: the handshake fails
        session.wait()
        assert session.alt_svc.state(url) == "tcp"
    assert datagram[0] & 0xC0 == 0xC0 and len(datagram) >= 1200  # a QUIC Initial, padded as Chrome's


def test_quic_and_tcp_race(context, echo_tls):
    """QUIC worked, then its datagrams go unanswered: the TCP connection, started 1.5 handshake
    times later, carries the request; the QUIC handshake does not hold it."""
    silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)  # receives, never answers
    silent.bind(("127.0.0.1", 0))
    url = f"{echo_tls}/cached?k=race&altsvc=h3%3D%22:{silent.getsockname()[1]}%22"
    try:
        with swhttp.Session(context, verify=False, cache=False) as session:
            session.get(url)
            session.alt_svc.working(url, 0.05)  # as after a handshake of 50 ms
            started = time.monotonic()
            response = session.get(url)
            elapsed = time.monotonic() - started
            assert response.http_version == 2 and 0.07 < elapsed < 1
            assert session.alt_svc.state(url) == "h3"  # QUIC is still trying, in the background
    finally:
        silent.close()


def test_stale_while_revalidate(context, echo):
    url = f"{echo}/cached?k=swr&cc=max-age%3D0,%20stale-while-revalidate%3D60&etag=s1&cookie=bg"
    with swhttp.Session(context) as session:
        first = session.get(url)
        started = time.monotonic()
        second = session.get(url)
        assert time.monotonic() - started < 0.5
        assert second.from_cache and second.stale and second.json() == first.json()
        session.wait()
        assert hits(url) == 2  # revalidated behind, with If-None-Match
        assert {c["name"]: c["value"] for c in context.cookies()}["bg"] == "304"  # its Set-Cookie, too
        assert session.get(url, cache="no-cache").revalidated


def check_blockfile(directory):
    """The invariants Chrome checks in a block-file cache: entries reachable from the index, each
    once, with a valid hash, in exactly one eviction list whose links and counters hold, and
    the blocks in use marked in the allocation maps (and no other)."""
    from stealthwright import chrome_cache as cc

    used = {}

    def mark(address):
        if address & 0x80000000 and cc._file_type(address) != cc.EXTERNAL:
            for block in range(cc._start(address), cc._start(address) + cc._blocks(address)):
                key = (cc._file_number(address), block)
                assert key not in used, f"block used twice: {key}"
                used[key] = address

    with cc.BlockfileCache(str(directory))._open(False) as op:
        mark(op.field(24, "<I"))  # Chrome's statistics
        entries = {}
        for bucket in range(op.table_len):
            address = op.table(bucket)
            while address:
                entry = op.entry(address)
                assert entry.valid() and entry.hash == cc.persistent_hash(op.key(entry))
                assert op.bucket(entry.hash) == bucket and address not in entries
                entries[address] = entry
                mark(address)
                mark(entry.rankings_node)
                mark(entry.long_key)
                for index in range(4):
                    mark(entry.data_addr[index])
                    size = entry.data_size[index]
                    if entry.data_addr[index]:
                        assert (size > cc.MAX_BLOCK_SIZE) == (cc._file_type(entry.data_addr[index]) == cc.EXTERNAL)
                address = entry.next
        assert op.field(8) == len(entries)
        assert op.field(48, "<q") == sum(e.key_length + sum(e.data_size) for e in entries.values())
        listed = set()
        for list_id in range(5):
            head, tail, size = op.lru("heads", list_id), op.lru("tails", list_id), op.lru("sizes", list_id)
            count, address, previous = 0, head, head
            while address:
                node = op.node(address)
                assert node.prev == previous and node.contents in entries
                assert node.valid() and not node.dirty
                assert cc._list_for(entries[node.contents].reuse_count, entries[node.contents].state) == list_id
                listed.add(node.contents)
                count += 1
                if node.next == address:
                    assert address == tail
                    break
                previous, address = address, node.next
            assert count == size, (list_id, count, size)
        assert listed == set(entries)
        for number in range(256):
            path = directory / f"data_{number}"
            if not path.exists():
                continue
            file = op.block_file(number)
            for block in range(file.max_entries):
                in_map = bool(file.map_word(block // 32) >> (block % 32) & 1)
                assert in_map == ((number, block) in used), (number, block)
            empty = [file.field(24 + 4 * i) for i in range(4)]
            file.fix_counters()
            assert empty == [file.field(24 + 4 * i) for i in range(4)]
    return len(entries)


@pytest.mark.parametrize("kind", ["blockfile", "simple"])
def test_disk_cache(context, echo, tmp_path, kind):
    """The disk cache is in Chrome's format, block files or simple, with Chrome's keys."""
    from stealthwright import chrome_cache

    chrome_cache.open_cache(str(tmp_path), kind)
    url = f"{echo}/cached?k=disk-{kind}&cc=max-age%3D600&etag=d1"
    with swhttp.Session(context, cache=tmp_path) as session:
        assert session.cache.disk.format == kind and session.cache.writable
        first = session.get(url)
    key = swhttp.HttpCache.key(url)
    assert key == f"1/0/_dk_http://127.0.0.1 http://127.0.0.1 {url}"
    disk = chrome_cache.open_cache(str(tmp_path))
    assert disk.keys() == [key]
    stored = disk.get(key)
    assert stored.status == 200 and stored.body == first.content and stored.alpn == "http/1.1"
    assert ("etag", '"d1"') in [(name.lower(), value) for name, value in stored.headers]
    with swhttp.Session(context, cache=str(tmp_path)) as session:  # another run
        again = session.get(url)
        assert again.from_cache and again.json() == first.json() and hits(url) == 1
        assert session.get(url, cache="no-cache").revalidated  # a 304 rewrites the entry
        assert disk.get(key).status == 200
        page = f"{echo}/page"
        other = "https://other.example/"
        fetched = session.get(url, mode="fetch", referer=page)  # the partition of its page: the same here
        assert fetched.from_cache
        session.get(url, mode="fetch", referer=other)  # another site's partition: not shared
        assert hits(url) == 3 and swhttp.HttpCache.key(url, ("https://other.example",) * 2 + (False,)) in disk.keys()
        cross = session.get(url, referer=other)  # a navigation from another site has its own key
        assert not cross.from_cache and any(k.startswith("1/0/_dk_cn_http://127.0.0.1 ") for k in disk.keys())
        session.post(url, data="x")  # an unsafe request removes the entry
        assert key not in disk.keys()
    if kind == "blockfile":
        check_blockfile(tmp_path)
    # bodies over 16 KB (files of their own), long keys (on several blocks, or apart), Vary
    cache = swhttp.HttpCache(tmp_path)
    with swhttp.Session(context, cache=cache) as session:
        urls = [f"{echo}/cached?k=size{index}-{kind}&cc=max-age%3D600&pad={pad}&q={'x' * length}"
                for index, (pad, length) in enumerate([(10, 0), (900, 100), (3000, 300), (20000, 600), (100, 1000),
                                                       (40000, 2000)])]
        bodies = [session.get(u).content for u in urls]
        vary = f"{echo}/cached?k=vary-{kind}&cc=max-age%3D600&vary=X-Test"
        session.get(vary, headers={"X-Test": "a"})
    with swhttp.Session(context, cache=str(tmp_path)) as session:
        assert [session.get(u).content for u in urls] == bodies and all(hits(u) == 1 for u in urls)
        assert session.get(vary, headers={"X-Test": "a"}).from_cache
        assert not session.get(vary, headers={"X-Test": "b"}).from_cache
        assert len(session.cache) == len(urls) + 3
        if kind == "blockfile":
            assert any(name.startswith("f_") for name in os.listdir(tmp_path))
            assert check_blockfile(tmp_path) == len(urls) + 3
        for u in urls[::2]:
            session.post(u, data="x")
        if kind == "blockfile":
            assert check_blockfile(tmp_path) == len(urls) // 2 + 3
    cache.clear()
    assert len(cache) == 0 and chrome_cache.open_cache(str(tmp_path)).format == kind


def test_cache_range(context, echo):
    """A Range request is served from a fresh complete entry (a 206 cut from it, as Chrome's
    PartialData), asks for the bytes as they are (Accept-Encoding: identity), and goes to the
    network when the entry cannot serve it."""
    url = f"{echo}/cached?k=range&cc=max-age%3D600&pad=500"
    with swhttp.Session(context) as session:
        full = session.get(url, mode="fetch")
        part = session.get(url, mode="fetch", headers={"Range": "bytes=10-19"})
        assert part.from_cache and part.status_code == 206 and part.content == full.content[10:20]
        assert part.headers["content-range"] == f"bytes 10-19/{len(full.content)}"
        assert part.headers["content-length"] == "10"
        tail = session.get(url, mode="fetch", headers={"Range": "bytes=-5"})
        assert tail.content == full.content[-5:] and tail.from_cache
        assert session.get(url, mode="fetch", headers={"Range": "bytes=5-"}).content == full.content[5:]
        assert hits(url) == 1
        beyond = session.get(url, mode="fetch", headers={"Range": f"bytes={len(full.content) + 10}-"})
        assert not beyond.from_cache and hits(url) == 2  # not satisfiable from the entry: the server's answer
        echoed = session.get(f"{echo}/echo", mode="fetch", headers={"Range": "bytes=0-1", "X-A": "b"}).json()
        assert dict((k.lower(), v) for k, v in echoed["headers"])["accept-encoding"] == "identity"
        assert names(echoed)[-1] == "range"  # after the cookies, as Chrome sends it
        gz = f"{echo}/cached?k=range-gz&cc=max-age%3D600&gzip=1&pad=500"
        session.get(gz, mode="fetch")
        assert not session.get(gz, mode="fetch", headers={"Range": "bytes=0-9"}).from_cache  # encoded: not cut


RANGED = bytes((i * 7 + i // 251) & 0xFF for i in range(3 * 1024 * 1024 + 500))


@pytest.fixture
def ranged():
    """A file served by ranges (206, strong ETag; 304 to If-None-Match, 200 when If-Range does
    not match), which logs the Range and conditional headers of each request."""
    log = []

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            if self.path == "/":
                body = b"<!DOCTYPE html><title>ranged</title>"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path != "/file":
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            log.append({k: v for k, v in self.headers.items() if k.lower() in ("range", "if-range", "if-none-match")})
            common = [("ETag", '"r1"'), ("Cache-Control", "max-age=600"), ("Accept-Ranges", "bytes"),
                      ("Content-Type", "application/octet-stream")]
            if self.headers.get("If-None-Match") == '"r1"':
                self.send_response(304)
                for name, value in common:
                    self.send_header(name, value)
                self.end_headers()
                return
            found = re.match(r"bytes=(\d+)-(\d*)$", self.headers.get("Range") or "")
            if found and self.headers.get("If-Range") in (None, '"r1"'):
                start = int(found.group(1))
                end = min(int(found.group(2)) if found.group(2) else len(RANGED) - 1, len(RANGED) - 1)
                body = RANGED[start:end + 1]
                self.send_response(206)
                self.send_header("Content-Range", f"bytes {start}-{end}/{len(RANGED)}")
            else:
                body = RANGED
                self.send_response(200)
            for name, value in common:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    def serve():
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}"

    servers = []
    yield serve, log
    for server in servers:
        server.shutdown()


RANGE_STEPS = ["bytes=0-4095", "bytes=1048576-1050623", "bytes=0-4095", "bytes=100-8191", "bytes=0-1048999",
               "bytes=1047000-1050000", "bytes=2000000-2000999"]


@pytest.mark.parametrize("kind", ["blockfile", "simple"])
def test_cache_partial_like_chrome(stealth, context, ranged, tmp_path, kind):
    """206 responses kept in sparse entries in Chrome's format: the same sequence of ranges asks
    the network for the same pieces (If-None-Match on a cached first piece, If-Range on a
    missing one, the 1 MiB children of block files) as Chrome, the bodies are right, and Chrome
    serves without a request what the session wrote."""
    from stealthwright import chrome_cache as cc

    serve, log = ranged
    # Chrome's default: block files on Windows and macOS, the simple cache on Linux.
    flags = [f"--enable-features=DiskCacheBackendExperiment:backend/{kind}"] if kind == "simple" or LINUX else []
    fetch = "([u, r]) => fetch(u, {headers: {Range: r}}).then(async r => [r.status, (await r.arrayBuffer()).byteLength])"

    def chrome_run(profile, url, steps):
        context = stealth.browser_type.launch_persistent_context(str(profile), channel=CHANNEL, headless=True,
                                                                 args=flags)
        page = context.pages[0] if context.pages else context.new_page()
        page.goto(url + "/")
        seen = []
        for step in steps:
            before = len(log)
            assert page.evaluate(fetch, [url + "/file", step])[0] == 206
            seen.append(log[before:])
        context.close()
        return seen

    browser_url = serve()
    browser = chrome_run(tmp_path / "chrome", browser_url, RANGE_STEPS)
    session_url = serve()
    directory = tmp_path / "session"
    cc.open_cache(str(directory), kind)
    seen = []
    with swhttp.Session(context, cache=directory) as session:
        for step in RANGE_STEPS:
            before = len(log)
            response = session.get(session_url + "/file", mode="fetch", referer=session_url + "/",
                                   headers={"Range": step})
            first, last = (int(n) for n in step[6:].split("-"))
            assert response.status_code == 206 and response.content == RANGED[first:last + 1], step
            assert response.headers["content-range"] == f"bytes {first}-{last}/{len(RANGED)}"
            seen.append(log[before:])
    assert seen == browser
    if kind == "blockfile":
        check_blockfile(directory)
    # the browser reads what the session wrote: no request for the ranges it holds
    profile = tmp_path / "shared"
    stealth.browser_type.launch_persistent_context(str(profile), channel=CHANNEL, headless=True, args=flags).close()
    shared = profile / "Default" / "Cache" / "Cache_Data"
    shared_url = serve()
    key = swhttp.HttpCache.key(shared_url + "/file", ("http://127.0.0.1",) * 2 + (False,))
    with swhttp.Session(context, cache=swhttp.HttpCache(shared)) as session:
        session.get(shared_url + "/file", mode="fetch", referer=shared_url + "/", headers={"Range": "bytes=0-4095"})
        assert [o for o, _ in swhttp.HttpCache(shared).disk.sparse_ranges(key, touch=False)] == [0]
    assert chrome_run(profile, shared_url, ["bytes=0-4095", "bytes=1000-2999"]) == [[], []]


def test_cache_partial_in_memory(context, ranged):
    """Without a disk, sparse entries stay in memory (exact ranges, as the simple cache)."""
    serve, log = ranged
    url = serve() + "/file"
    with swhttp.Session(context) as session:
        for step in ("bytes=10-1999", "bytes=10-1999", "bytes=5000-5999", "bytes=10-5999"):
            first, last = (int(n) for n in step[6:].split("-"))
            assert session.get(url, mode="fetch", headers={"Range": step}).content == RANGED[first:last + 1]
        assert [entry.get("If-Range") or entry.get("If-None-Match") for entry in log] == \
            [None, '"r1"', '"r1"', '"r1"']
        assert [entry["Range"] for entry in log] == ["bytes=10-1999", "bytes=5000-5999", "bytes=10-1999",
                                                     "bytes=2000-4999"]


@pytest.mark.parametrize("kind", ["blockfile", "simple"])
def test_disk_cache_use_on_read(tmp_path, kind):
    """Reading an entry counts as a use, as Chrome's: block files move it to the head of its
    eviction list (used once, then often from the tenth use), simple files get their times."""
    from stealthwright import chrome_cache as cc

    disk = cc.open_cache(str(tmp_path), kind)
    keys = [f"1/0/_dk_http://a.test http://a.test http://a.test/{n}" for n in range(2)]
    for key in keys:
        disk.put(cc.StoredResponse(key, 200, "OK", [("Cache-Control", "max-age=60")], b"x", 1.0, 2.0,
                                   alpn="http/1.1"))
    if kind == "simple":
        path = disk._path(keys[0].encode())
        os.makedirs(tmp_path / "index-dir", exist_ok=True)
        (tmp_path / "index-dir" / "the-real-index").write_bytes(b"stale")
        os.utime(path, (1_000_000_000, 1_000_000_000))
        assert disk.get(keys[0]) is not None
        assert os.path.getmtime(path) > time.time() - 60 and not (tmp_path / "index-dir" / "the-real-index").exists()
        os.utime(path, (1_000_000_000, 1_000_000_000))
        assert disk.get(keys[0], touch=False) is not None and os.path.getmtime(path) == 1_000_000_000
        return

    def state(key):
        with disk._open(False) as op:
            entry, _ = op.find(key.encode())
            node = op.node(entry.rankings_node)
            return entry.reuse_count, node.last_used, node.last_modified, op.lru("heads", cc._list_for(
                entry.reuse_count, entry.state)) == node.address

    count, used, modified, _ = state(keys[0])
    assert count == 0
    time.sleep(0.01)
    assert disk.get(keys[0]) is not None
    count, used_after, modified_after, at_head = state(keys[0])
    assert count == 1 and used_after > used and modified_after == modified and at_head
    for _ in range(9):
        disk.get(keys[0])
    assert state(keys[0])[0] == 10 and state(keys[0])[3]
    disk.get(keys[1])
    disk.get(keys[1], touch=False)
    assert state(keys[1])[0] == 1 and state(keys[1])[3]
    assert check_blockfile(tmp_path) == 2
    with disk._open(False) as op:
        assert [op.lru("sizes", n) for n in (cc.NO_USE, cc.LOW_USE, cc.HIGH_USE)] == [0, 1, 1]


def test_disk_cache_eviction_blockfile(tmp_path):
    """Chrome's eviction of block files (Eviction::TrimCacheV2): past max_disk_bytes, down to it
    less 1 MiB, from the tail of the list of entries never used again; evicted entries keep
    their record in the list of deleted entries, and come back with their counters when written
    again; an old enough tail is taken first, from any list."""
    from stealthwright import chrome_cache as cc

    cc.open_cache(str(tmp_path), "blockfile")
    cache = swhttp.HttpCache(tmp_path, max_disk_bytes=3 * 1024 * 1024)
    disk = cache.disk
    keys = [f"1/0/_dk_http://a.test http://a.test http://a.test/{n}" for n in range(8)]

    def put(key):
        entry = swhttp.CacheEntry(key, key.rsplit(" ", 1)[1], 200, "OK", [("Cache-Control", "max-age=60")], 2, {},
                                  1.0, 2.0, content=bytes(400_000))
        assert cache._save(entry)

    def record(key):
        with disk._open(False) as op:
            entry, _ = op.find(key.encode())
            return entry

    for key in keys[:7]:
        put(key)
    disk.get(keys[0])  # used once: the list of entries used again
    put(keys[7])  # 3.2 MB: down to 2 MiB, from the oldest entries never used again
    assert set(disk.keys()) == {keys[0], *keys[4:]}
    assert all(record(key).state == cc.ENTRY_EVICTED and record(key).data_size[1] == 0 for key in keys[1:4])
    assert check_blockfile(tmp_path) == 8
    with disk._open(False) as op:
        assert op.lru("sizes", cc.DELETED) == 3
    put(keys[1])  # written again: its record back, as an entry used once
    again = record(keys[1])
    assert again.state == cc.ENTRY_NORMAL and again.refetch_count == 1 and again.reuse_count == 1
    check_blockfile(tmp_path)
    # an entry unused for over two weeks goes first, even from the list of entries used again
    with disk._open(True) as op:
        node = op.node(record(keys[0]).rankings_node)
        node.last_used = cc.chrome_time(time.time() - 15 * 24 * 3600)
    put(keys[2])  # 2.8 MB: no eviction yet
    extra = "1/0/_dk_http://a.test http://a.test http://a.test/new"
    put(extra)  # 3.2 MB: that list is taken, from its tail (0, then 1 and 2, written again later)
    assert set(disk.keys()) == {*keys[4:], extra}
    check_blockfile(tmp_path)


def test_disk_cache_eviction_simple(tmp_path):
    """Chrome's eviction of the simple cache (SimpleIndex): past max_disk_bytes less 5 %, the
    entries of highest (seconds unused) x (size + 512) first, down to less 10 %."""
    from stealthwright import chrome_cache as cc

    cc.open_cache(str(tmp_path), "simple")
    cache = swhttp.HttpCache(tmp_path, max_disk_bytes=100_000)
    disk = cache.disk
    keys = {name: f"1/0/_dk_http://a.test http://a.test http://a.test/{name}" for name in "abcd"}
    sizes = {"a": 4000, "b": 30000, "c": 30000, "d": 30000}
    ages = {"a": 1000, "b": 300, "c": 10}

    def put(name):
        key = keys[name]
        entry = swhttp.CacheEntry(key, key.rsplit(" ", 1)[1], 200, "OK", [("Cache-Control", "max-age=60")], 2, {},
                                  1.0, 2.0, content=os.urandom(sizes[name]))
        assert cache._save(entry)

    for name in "abc":
        put(name)
        when = time.time() - ages[name]
        os.utime(disk._path(keys[name].encode()), (when, when))
    assert disk.size < 95_000
    put("d")  # over 95 000 bytes: b (younger than a, but much bigger) goes, and that is enough
    assert set(disk.keys()) == {keys["a"], keys["c"], keys["d"]} and disk.size <= 90_000


def test_disk_cache_certificates(context, echo_tls, tmp_path):
    """An HTTPS entry keeps the server's certificate chain and connection status as Chrome's
    (net::SSLInfo), the connection reused or not."""
    from stealthwright import chrome_cache

    with open(os.path.join(os.path.dirname(__file__), "certs", "localhost.pem"), encoding="ascii") as file:
        leaf = ssl.PEM_cert_to_DER_cert(file.read())
    urls = [f"{echo_tls}/cached?k=tls-{n}&cc=max-age%3D600" for n in range(2)]
    with swhttp.Session(context, cache=tmp_path, verify=False, http3=False) as session:
        responses = [session.get(url) for url in urls]
    assert all(response.tls[0][0] == leaf for response in responses)
    disk = chrome_cache.open_cache(str(tmp_path))
    for url in urls:
        stored = disk.get(swhttp.HttpCache.key(url))
        assert stored.certificates[0] == leaf and stored.cert_status == 0
        assert stored.connection_status >> 20 == 6 and stored.connection_status & 0xFFFF in (0x1301, 0x1302, 0x1303)
        assert chrome_cache.StoredResponse.from_streams(stored.key, stored.response_info(), b"").certificates == \
            stored.certificates


def test_cache_shared_with_chrome(stealth, echo, tmp_path):
    """The cache of a Chrome profile: what the browser cached is served by the session and what
    the session cached is served by the browser."""
    profile = tmp_path / "profile"
    page_url = f"{echo}/page"
    by_browser = f"{echo}/cached?k=chrome-browser&cc=max-age%3D600&gzip=1&pad=40000"
    by_browser_small = f"{echo}/cached?k=chrome-browser-small&cc=max-age%3D600&gzip=1&pad=300"
    by_session = f"{echo}/cached?k=chrome-session&cc=max-age%3D600&pad=3000"
    by_session_big = f"{echo}/cached?k=chrome-session-big&cc=max-age%3D600&pad=30000"
    fetch = "u => fetch(u).then(r => r.json())"

    def launch():
        context = stealth.browser_type.launch_persistent_context(str(profile), channel=CHANNEL, headless=HEADLESS)
        page = context.pages[0] if context.pages else context.new_page()
        page.goto(page_url)
        return context, page

    context, page = launch()
    from_browser = [page.evaluate(fetch, u) for u in (by_browser, by_browser_small)]
    with swhttp.Session(context, cache=swhttp.HttpCache.for_profile(profile)) as session:
        identity = session.identity
        assert not session.cache.writable  # the browser has it open: read only
    context.close()

    cache = swhttp.HttpCache.for_profile(profile)
    assert cache.writable and cache.disk.format == ("blockfile" if os.name == "nt" else "simple")
    with swhttp.Session(identity=identity, cache=cache) as session:
        for u, body in zip((by_browser, by_browser_small), from_browser):
            response = session.get(u, mode="fetch", referer=page_url)
            assert response.from_cache and response.json() == body and hits(u) == 1
        mine = [session.get(u, mode="fetch", referer=page_url).json() for u in (by_session, by_session_big)]
    if cache.disk.format == "blockfile":
        check_blockfile(profile / "Default" / "Cache" / "Cache_Data")

    context, page = launch()
    try:
        assert [page.evaluate(fetch, u) for u in (by_session, by_session_big)] == mine
        assert hits(by_session) == 1 and hits(by_session_big) == 1  # from the session's entries
        assert page.evaluate(fetch, by_browser) == from_browser[0] and hits(by_browser) == 1
    finally:
        context.close()


@pytest.mark.skipif(os.environ.get("STEALTHWRIGHT_TEST_NETWORK") != "1", reason="asks example.com and cdn.jsdelivr.net")
def test_cache_shared_with_chrome_https(stealth, tmp_path):
    """The same over HTTPS, with Vary: Accept-Encoding and Brotli bodies: Chrome serves the
    session's entry from its disk cache (DevTools says fromDiskCache), and the session Chrome's."""
    profile = tmp_path / "profile"
    page_url = "https://example.com/"
    by_browser = "https://cdn.jsdelivr.net/npm/jquery@3.7.0/dist/jquery.min.js"
    by_session = "https://cdn.jsdelivr.net/npm/jquery@3.7.1/dist/jquery.min.js"
    fetch = "u => fetch(u).then(r => r.text())"

    def launch():
        context = stealth.browser_type.launch_persistent_context(str(profile), channel=CHANNEL, headless=HEADLESS)
        page = context.pages[0] if context.pages else context.new_page()
        page.goto(page_url)
        cdp = context.new_cdp_session(page)
        cdp.send("Network.enable")
        seen = {}
        cdp.on("Network.responseReceived",
               lambda event: seen.__setitem__(event["response"]["url"], event["response"].get("fromDiskCache")))
        return context, page, seen

    context, page, seen = launch()
    text = page.evaluate(fetch, by_browser)
    assert seen.get(by_browser) is False
    with swhttp.Session(context) as session:
        identity = session.identity
    context.close()

    with swhttp.Session(identity=identity, cache=swhttp.HttpCache.for_profile(profile)) as session:
        stored = session.cache.disk.get(swhttp.HttpCache.key(by_browser, ("https://example.com",) * 2 + (False,)))
        assert dict((k.lower(), v) for k, v in stored.headers)["content-encoding"] == "br" and stored.vary
        response = session.get(by_browser, mode="fetch", referer=page_url)
        assert response.from_cache and response.text == text
        mine = session.get(by_session, mode="fetch", referer=page_url)
        assert not mine.from_cache and "jQuery v3.7.1" in mine.text
        written = session.cache.disk.get(swhttp.HttpCache.key(by_session, ("https://example.com",) * 2 + (False,)))
        assert written.certificates and written.connection_status == stored.connection_status  # as Chrome's

    context, page, seen = launch()
    try:
        assert page.evaluate(fetch, by_session) == mine.text and seen[by_session] is True
    finally:
        context.close()


def test_async_background(echo, echo_tls):
    from stealthwright.async_api import async_playwright

    async def run():
        async with async_playwright() as p:
            browser = await p.chromium.launch(channel=CHANNEL, headless=HEADLESS)
            context = await browser.new_context()
            async with await swhttp.AsyncSession.create(context, verify=False) as session:
                swr = f"{echo}/cached?k=aswr&cc=max-age%3D0,%20stale-while-revalidate%3D60&etag=a1"
                await session.get(swr)
                stale = (await session.get(swr)).stale
                h3 = f"{echo_tls}/cached?k=ah3&altsvc=h3%3D%22:{echo_tls.rsplit(':', 1)[1]}%22"
                await session.get(h3)
                version = (await session.get(h3)).http_version
                await session.wait()
                state = session.alt_svc.state(h3)
                silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                silent.bind(("127.0.0.1", 0))
                race = f"{echo_tls}/cached?k=arace&altsvc=h3%3D%22:{silent.getsockname()[1]}%22"
                await session.get(race)
                session.alt_svc.working(race, 0.05)
                started = time.monotonic()
                raced = (await session.get(race)).http_version
                elapsed = time.monotonic() - started
            silent.close()
            await browser.close()
            return stale, hits(swr), version, state, raced, elapsed

    with concurrent.futures.ThreadPoolExecutor(1) as executor:
        stale, count, version, state, raced, elapsed = executor.submit(asyncio.run, run()).result()
    assert stale and count == 2 and version == 2 and state == "tcp"
    assert raced == 2 and elapsed < 1


def test_requests_sent_by_the_browser(context, echo):
    """page=: the browser's own fetch(): its cookies, its cache, its connections."""
    context.add_cookies([{"name": "a", "value": "1", "url": echo}])
    page = context.new_page()
    page.goto(f"{echo}/page")
    url = f"{echo}/cached?k=browser&cc=max-age%3D60"
    with swhttp.Session(context) as session:
        first = session.get(url, page=page)
        second = session.get(url, page=page)
        posted = session.post(f"{echo}/echo", json={"x": 1}, page=page)
        with pytest.raises(ValueError):
            session.get(url, page=page, mode="navigate")
    assert hits(url) == 1 and second.json() == first.json()  # the second one from the browser's cache
    assert page.evaluate("performance.getEntriesByName(location.origin + '/cached?k=browser&cc=max-age%3D60').length",
                         isolated_context=False) == 0  # unseen by the page
    sent = first.json()
    assert header(sent, "cookie") == "a=1" and header(sent, "sec-fetch-mode") == "cors"
    assert header(sent, "user-agent") == page.evaluate("navigator.userAgent")
    assert json.loads(posted.json()["body"]) == {"x": 1} and posted.ok


@pytest.mark.skipif(os.environ.get("STEALTHWRIGHT_TEST_NETWORK") != "1", reason="asks fp.impersonate.pro")
def test_http3_like_the_browser(context):
    """HTTP/2 first, the QUIC handshake behind, then HTTP/3 on it, with the browser's QUIC fingerprint."""
    url = "https://fp.impersonate.pro/api/http3"
    page = context.new_page()
    page.goto(url)
    for _ in range(10):  # Chrome keeps its HTTP/2 connection until its QUIC one is up
        browser = page.evaluate("u => fetch(u, {cache: 'no-store'}).then(r => r.json())", url)
        if browser.get("protocol") == "http3":
            break
        time.sleep(0.3)
    with swhttp.Session(context, cache=False) as session:
        first, second = session.get(url), session.get(url)
        session.wait()
        third = session.get(url)
        for quic in session.quic.values():  # the QUIC connection closes: a new race, QUIC wins it
            quic.curl.close()
        session.quic.clear()
        started = time.monotonic()
        fourth = session.get(url)
        elapsed = time.monotonic() - started
    assert browser["protocol"] == "http3" and first.http_version == 3 and second.http_version == 3
    assert third.http_version == 30 and fourth.http_version == 30 and elapsed < 2
    data = third.json()
    assert data["quic"] == browser["quic"]
    assert data["http3"]["perk_hash_normalized"] == browser["http3"]["perk_hash_normalized"]
    assert data["tls"]["ja3n"]["hash"] == browser["tls"]["ja3n"]["hash"]


def test_a_socks_proxy_resolves_the_names():
    """Not the DNS of this machine, which would say which sites it goes to."""
    import socketserver

    asked = []

    class Socks(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.recv(300)
            self.request.sendall(b"\x05\x00")
            asked.append(self.request.recv(300)[3])  # 3: a name; 1: an address

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Socks)
    server.daemon_threads, server.block_on_close = True, False  # server_close() would wait for a client that stays
    threading.Thread(target=server.serve_forever, daemon=True).start()
    identity = swhttp.Identity("Mozilla/5.0 Chrome/150.0.0.0", "", "?0", "", "*/*", "en")
    try:
        address = f"127.0.0.1:{server.server_address[1]}"
        for proxy in (f"socks5://{address}", {"server": f"socks5://{address}"}):
            with swhttp.Session(identity=identity, proxy=proxy, timeout=5) as http, pytest.raises(OSError):
                http.get("http://localhost/")
    finally:
        server.shutdown()
        server.server_close()
    assert asked == [3, 3]
    assert swhttp._proxy_url({"server": "socks5://a:1", "username": "u", "password": "p@"}) == "socks5h://u:p%40@a:1"
    assert swhttp._proxy_url("socks4://a:1") == "socks4a://a:1"
    assert swhttp._proxy_url("a:1") == "http://a:1" and swhttp._proxy_url(None) is None
