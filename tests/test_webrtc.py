"""WebRTC behind a proxy: a page must not learn the address of the machine from a STUN server.

A local STUN server answers each request with the same address, as the one of this machine: a page that
gets it in a srflx candidate has seen what WebRTC sends outside the proxy."""

import http.server
import ipaddress
import json
import os
import socket
import socketserver
import struct
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from conftest import CHANNEL, HEADLESS

HERE = Path(__file__).parent
MAPPED = "198.51.100.7"

GATHER = """async (stun) => {
  if (typeof RTCPeerConnection !== 'function') return []
  const connection = new RTCPeerConnection({ iceServers: [{ urls: stun }] }), found = []
  connection.createDataChannel('')
  connection.onicecandidate = (event) => event.candidate && found.push(event.candidate.candidate)
  await connection.setLocalDescription(await connection.createOffer())
  await new Promise((done) => {
    connection.onicegatheringstatechange = () => connection.iceGatheringState === 'complete' && done()
    setTimeout(done, 8000)
  })
  connection.close()
  return found
}"""


class Stun(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        if len(data) < 20 or data[:2] != b"\x00\x01":
            return
        cookie = 0x2112A442
        attribute = struct.pack("!HHBBHI", 0x0020, 8, 0, 1, 40000 ^ (cookie >> 16), int(ipaddress.IPv4Address(MAPPED)) ^ cookie)
        sock.sendto(struct.pack("!HHI", 0x0101, len(attribute), cookie) + data[8:20] + attribute, self.client_address)


class Proxy(http.server.BaseHTTPRequestHandler):
    """A proxy that answers every http:// page itself."""

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<!DOCTYPE html><title>page</title>")

    def log_message(self, *arguments):
        pass


@pytest.fixture(scope="module")
def proxy():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield {"server": f"http://127.0.0.1:{server.server_address[1]}"}
    server.shutdown()
    server.server_close()


@pytest.fixture(scope="module")
def stun():
    # Firefox does not ask a STUN server on 127.0.0.1: the address of the network card (nothing is sent).
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("192.0.2.1", 9))
            address = probe.getsockname()[0]
    except OSError:
        pytest.skip("no network card with an IPv4 address")
    server = socketserver.ThreadingUDPServer((address, 0), Stun)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"stun:{address}:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def seen(context, stun, url="http://site.test/"):
    page = context.new_page()
    page.goto(url)  # Firefox looks at the proxy of the page
    return any(MAPPED in candidate for candidate in page.evaluate(GATHER, stun))


def test_chrome(playwright, stun, proxy, tmp_path):
    browser = playwright.chromium.launch(channel=CHANNEL, headless=HEADLESS)
    try:
        assert not seen(browser.new_context(proxy=proxy), stun)
        assert not seen(browser.new_context(), stun, "about:blank")  # Chrome: nor without
    finally:
        browser.close()
    # A profile that has its own policy keeps it; the test sees then what a page would see.
    (tmp_path / "Default").mkdir()
    (tmp_path / "Default" / "Preferences").write_text(json.dumps({"webrtc": {"ip_handling_policy": "default"}}))
    context = playwright.chromium.launch_persistent_context(tmp_path, channel=CHANNEL, headless=HEADLESS, proxy=proxy)
    try:
        assert seen(context, stun)
    finally:
        context.close()


def test_a_new_profile_gets_the_policy(playwright, stun, tmp_path):
    context = playwright.chromium.launch_persistent_context(tmp_path, channel=CHANNEL, headless=HEADLESS)
    try:
        assert not seen(context, stun, "about:blank")
    finally:
        context.close()
    assert json.loads((tmp_path / "Default" / "Preferences").read_text())["webrtc"]["ip_handling_policy"] == "disable_non_proxied_udp"


def test_firefox(playwright, stun, proxy):
    browser = playwright.firefox.launch(headless=HEADLESS)
    try:
        assert not seen(browser.new_context(proxy=proxy), stun)
        assert seen(browser.new_context(), stun, "about:blank")  # Firefox: only behind one
    finally:
        browser.close()
    browser = playwright.firefox.launch(headless=HEADLESS, firefox_user_prefs={"media.peerconnection.ice.proxy_only_if_behind_proxy": False})
    try:
        assert seen(browser.new_context(proxy=proxy), stun)
    finally:
        browser.close()


def test_left_as_it_is(stun, proxy):
    code = f"""
import sys; sys.path.insert(0, {str(HERE)!r})
from stealthwright.sync_api import sync_playwright
from test_webrtc import seen
with sync_playwright() as p:
    browser = p.chromium.launch(channel={CHANNEL!r}, headless={HEADLESS!r})
    assert seen(browser.new_context(proxy={proxy!r}), {stun!r})
"""
    done = subprocess.run([sys.executable, "-c", code], env={**os.environ, "STEALTHWRIGHT_ALLOW_WEBRTC_UDP": "1"},
                          capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr[-2000:]
