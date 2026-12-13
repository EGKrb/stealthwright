"""stealthwright.http: curl_cffi requests with the browser's TLS fingerprint, headers and cookies."""

import asyncio
import concurrent.futures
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

from conftest import CHANNEL, HEADLESS

pytest.importorskip("curl_cffi")

from curl_cffi import CurlInfo  # noqa: E402
from curl_cffi.requests import impersonate as curl_impersonate  # noqa: E402

from stealthwright import http as swhttp  # noqa: E402


class EchoHandler(http.server.BaseHTTPRequestHandler):
    """/echo: the request as JSON; /set, /delete: cookies; /redirect: a redirect; /page: HTML;
    /cached: the request and a count, with ?cc= Cache-Control, ?etag=, ?modified=, ?vary=, ?altsvc=."""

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
            self._reply(200, json.dumps(payload).encode(), headers)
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
    server.socket = tls.wrap_socket(server.socket, server_side=True)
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
        session.cache._entries[swhttp._cache_key(url)][0].headers["etag"] = '"other"'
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
        assert options["http_version"] == "v3only" and options["timeout"] == pytest.approx((0.3, 29.7))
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


def test_disk_cache(context, echo, tmp_path):
    url = f"{echo}/cached?k=disk&cc=max-age%3D600&etag=d1"
    with swhttp.Session(context, cache=tmp_path) as session:
        first = session.get(url)
    assert len(list(tmp_path.glob("*.json"))) == 1 and len(list(tmp_path.glob("*.body"))) == 1
    with swhttp.Session(context, cache=str(tmp_path)) as session:  # another run
        again = session.get(url)
        assert again.from_cache and again.json() == first.json() and hits(url) == 1
        assert session.get(url, cache="no-cache").revalidated  # a 304 updates the stored headers
        session.post(url, data="x")  # and an unsafe request removes the files
    assert not list(tmp_path.glob("*.json"))
    cache = swhttp.HttpCache(tmp_path, max_bytes=2000)
    with swhttp.Session(context, cache=cache) as session:
        for index in range(5):
            session.get(f"{echo}/cached?k=evict{index}&cc=max-age%3D600")
    assert len(cache) < 5 and len(list(tmp_path.glob("*.json"))) == len(cache)
    cache.clear()
    assert not list(tmp_path.iterdir())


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
            await browser.close()
            return stale, hits(swr), version, state

    with concurrent.futures.ThreadPoolExecutor(1) as executor:
        stale, count, version, state = executor.submit(asyncio.run, run()).result()
    assert stale and count == 2 and version == 2 and state == "tcp"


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
        connects = next(iter(session.quic.values())).curl.getinfo(CurlInfo.NUM_CONNECTS)
    assert browser["protocol"] == "http3" and first.http_version == 3 and second.http_version == 3
    assert third.http_version == 30 and connects == 0  # on the connection of the background handshake
    data = third.json()
    assert data["quic"] == browser["quic"]
    assert data["http3"]["perk_hash_normalized"] == browser["http3"]["perk_hash_normalized"]
    assert data["tls"]["ja3n"]["hash"] == browser["tls"]["ja3n"]["hash"]
