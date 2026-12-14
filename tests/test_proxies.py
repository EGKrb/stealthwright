"""stealthwright.proxies. A stand-in with mubeng's command line and output answers in most tests;
test_the_packaged_mubeng runs the real one, if the wheel was built with it."""

import base64
import http.server
import json
import os
import socketserver
import ssl
import sys
import threading

import pytest

from stealthwright import proxies
from stealthwright.proxies import NoProxyLeft, Proxy, ProxyPool, _seconds, find_mubeng

# Answers for the hosts live-*, as mubeng --check --output-format does; notes how it was called.
STAND_IN = '''
import json, os, sys
arguments = sys.argv[1:]
path = arguments[arguments.index("--file") + 1]
url = open(path, encoding="utf-8").read().strip()
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "calls.jsonl"), "a", encoding="utf-8") as calls:
    calls.write(json.dumps({"arguments": arguments, "url": url, "path": path, "secret": os.environ.get("SECRET")}) + "\\n")
print("banner", file=sys.stderr)
country = url.rsplit("@", 1)[-1].split("//")[-1].split(".")[0].removeprefix("live-").upper()
if "live-" in url:
    values = {"ip": "203.0.113.9", "country": country, "region": "Land", "city": "Stadt", "timezone": "Europe/Berlin",
              "org": "AS1 \\u00c9xample", "duration": "1.25s"}
    text = arguments[arguments.index("--output-format") + 1]
    for key, value in values.items():
        text = text.replace("{{" + key + "}}", value)
    sys.stdout.buffer.write((text + "\\n").encode("utf-8"))
'''


@pytest.fixture
def stand_in(tmp_path):
    script = tmp_path / "stand_in.py"
    script.write_text(STAND_IN, encoding="utf-8")
    if sys.platform == "win32":
        executable = tmp_path / "mubeng.bat"
        executable.write_text(f'@"{sys.executable}" -I "{script}" %*\n')
    else:
        executable = tmp_path / "mubeng"
        executable.write_text(f'#!/bin/sh\nexec "{sys.executable}" -I "{script}" "$@"\n')
        executable.chmod(0o755)

    def calls():
        return [json.loads(line) for line in (tmp_path / "calls.jsonl").read_text(encoding="utf-8").splitlines()]

    return executable, calls


def test_parse():
    proxy = Proxy.parse(" http://us%40er:p%3Ass@proxy.test:8080 ")
    assert (proxy.server, proxy.username, proxy.password) == ("http://proxy.test:8080", "us@er", "p:ss")
    assert proxy.url == "http://us%40er:p%3Ass@proxy.test:8080" and "p:ss" not in repr(proxy)
    assert proxy.settings == {"server": "http://proxy.test:8080", "username": "us@er", "password": "p:ss"}
    assert Proxy.parse("10.0.0.1:3128").settings == {"server": "http://10.0.0.1:3128"}
    assert Proxy.parse("socks5://[::1]:1080").server == "socks5://[::1]:1080"
    assert proxy.context_options() == {"proxy": proxy.settings}
    for wrong in ("ftp://a:1", "http://nohost", "http://a:99999", "", "http://{{SECRET}}.evil.test:80"):
        with pytest.raises(ValueError):
            Proxy.parse(wrong)


def test_from_file(tmp_path):
    file = tmp_path / "proxies.txt"
    file.write_text("# list\n\nhttp://a:1\nhttp://a:1\nsocks5://b:2\n", encoding="utf-8")
    assert [proxy.server for proxy in ProxyPool.from_file(file).proxies] == ["http://a:1", "socks5://b:2"]
    file.write_text("http://a:1\nftp://user:hidden@b:2\n", encoding="utf-8")
    with pytest.raises(ValueError, match="line 2") as caught:
        ProxyPool.from_file(file)
    assert "hidden" not in str(caught.value)


def test_rotation():
    pool = ProxyPool(["a:1", "b:1", "c:1"])
    a, b, c = pool.proxies
    assert [pool.next() for _ in range(4)] == [a, b, c, a]
    pool.remove(a)  # already had its turn: b is still next
    pool.remove(a)
    assert [pool.next() for _ in range(3)] == [b, c, b]
    pool.remove(b)
    pool.remove(c)
    with pytest.raises(NoProxyLeft):
        pool.next()
    assert len(pool) == 0
    assert {ProxyPool([a, b], method="random").next() for _ in range(60)} == {a, b}
    with pytest.raises(ValueError):
        ProxyPool([], method="other")


def test_check(stand_in, monkeypatch):
    executable, calls = stand_in
    monkeypatch.setenv("SECRET", "value")
    pool = ProxyPool(["http://user:pw@live-de.test:1", "dead.test:1", "live-fr.test:1", "live-us.test:1"])
    live = pool.check(countries=["de", "FR"], mubeng=executable, workers=3)
    assert [proxy.country for proxy in live] == ["DE", "FR"] and pool.proxies == live
    first = live[0]
    assert (first.ip, first.city, first.org, first.duration) == ("203.0.113.9", "Stadt", "AS1 Éxample", 1.25)
    assert first.password == "pw" and first.context_options()["timezone_id"] == "Europe/Berlin"
    seen = calls()
    assert len(seen) == 4  # a process by proxy
    for call in seen:
        assert call["arguments"][call["arguments"].index("--goroutine") + 1] == "1"
        assert "pw" not in " ".join(call["arguments"]) and call["secret"] is None
        assert not os.path.exists(call["path"])


def test_find_mubeng(stand_in, monkeypatch, tmp_path):
    executable, _ = stand_in
    monkeypatch.setenv("PATH", str(tmp_path / "none"))
    monkeypatch.delenv("STEALTHWRIGHT_MUBENG", raising=False)
    monkeypatch.setattr(proxies, "_PACKAGED", executable)
    assert find_mubeng() == str(executable)
    monkeypatch.setattr(proxies, "_PACKAGED", tmp_path / "none")
    with pytest.raises(FileNotFoundError, match="STEALTHWRIGHT_MUBENG"):
        find_mubeng()
    monkeypatch.setenv("STEALTHWRIGHT_MUBENG", str(executable))
    assert os.path.samefile(find_mubeng(), executable)


@pytest.mark.skipif(not proxies._PACKAGED.exists(), reason="the wheel was built without mubeng")
def test_the_packaged_mubeng(monkeypatch):
    """The real executable, offline: the proxy plays ipinfo.io itself, with a certificate of its own.
    That mubeng accepts it is the limit the README gives: a proxy can lie about where it is."""
    monkeypatch.delenv("STEALTHWRIGHT_MUBENG", raising=False)
    certs = os.path.join(os.path.dirname(__file__), "certs")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(os.path.join(certs, "localhost.pem"), os.path.join(certs, "localhost-key.pem"))
    asked = []

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            target, user = self.rfile.readline().split()[1].decode(), None
            while line := self.rfile.readline().strip():
                if line.lower().startswith(b"proxy-authorization:"):
                    user = base64.b64decode(line.split()[-1]).decode()
            asked.append((target, user))
            if user not in ("de:1", "us:1"):
                self.wfile.write(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
                return
            self.wfile.write(b"HTTP/1.1 200 OK\r\n\r\n")
            with tls.wrap_socket(self.request, server_side=True) as connection:
                connection.recv(65536)
                body = json.dumps({"ip": "203.0.113.9", "city": "Köln", "region": "NRW", "country": user[:2].upper(),
                                   "org": "AS1 Test", "timezone": "Europe/Berlin"}).encode()
                connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n"
                                   b"Content-Length: %d\r\n\r\n" % len(body) + body)

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        address = f"127.0.0.1:{server.server_address[1]}"
        pool = ProxyPool([f"http://{user}@{address}" for user in ("de:1", "us:1", "no:1")] + ["http://127.0.0.1:9"])
        live = pool.check(countries=["DE"], timeout=10)
    finally:
        server.shutdown()
        server.server_close()
    assert [(proxy.username, proxy.ip, proxy.country, proxy.city, proxy.timezone, proxy.org) for proxy in live] == [
        ("de", "203.0.113.9", "DE", "Köln", "Europe/Berlin", "AS1 Test")]
    assert live[0].duration > 0
    assert {("ipinfo.io:443", user) for user in ("de:1", "us:1", "no:1")} <= set(asked)


def test_durations():
    assert _seconds("245ms") == pytest.approx(0.245) and _seconds("1m2.5s") == pytest.approx(62.5)
    assert _seconds("") is None


def test_a_proxy_by_context(stealth):
    """Each context goes through its own proxy, with its credentials."""
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            credentials = self.headers.get("Proxy-Authorization")
            if credentials is None:
                self.send_response(407)
                self.send_header("Proxy-Authenticate", 'Basic realm="proxy"')
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            seen.append((self.path, base64.b64decode(credentials.split()[1]).decode()))
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *arguments):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        address = f"127.0.0.1:{server.server_address[1]}"
        pool = ProxyPool([f"http://one:1@{address}", f"http://two:2@{address}"])
        for _ in range(2):
            context = stealth.new_context(**pool.next().context_options())
            assert context.new_page().goto("http://site.test/").text() == "ok"
            context.close()
    finally:
        server.shutdown()
    users = [user for path, user in seen if path == "http://site.test/"]
    assert users == ["one:1", "two:2"]
