"""stealthwright.http: curl_cffi requests with the browser's TLS fingerprint, headers and cookies."""

import asyncio
import concurrent.futures
import http.server
import json
import os
import re
import threading
from urllib.parse import parse_qs, urlsplit

import pytest

from conftest import CHANNEL, HEADLESS

pytest.importorskip("curl_cffi")

from curl_cffi.requests import impersonate as curl_impersonate  # noqa: E402

from stealthwright import http as swhttp  # noqa: E402


class EchoHandler(http.server.BaseHTTPRequestHandler):
    """/echo: the request as JSON; /set, /delete: cookies; /redirect: a redirect; /page: HTML."""

    protocol_version = "HTTP/1.1"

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
