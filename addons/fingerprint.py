"""Realistic fingerprints, true to the machine, applied the native way.

browserforge (vendored, Apache-2.0) draws fingerprints from the statistics of real visitors. Here
the draw is conditioned on the real browser and machine, read once by a probe: what Chrome cannot
change without scripts in the page (user agent and client hints, GPU, memory, fonts, and the
screen of a headed browser) is fixed to its real value, and browserforge draws the rest to go
with it. stealthwright then applies the drawn values with Chrome's switches and CDP only:

- the screen (size, pixel ratio, work area) in headless mode, with --screen-info; the window's
  place and size with --window-position and --window-size;
- the languages: --lang and --accept-lang (navigator.language(s), Intl, Accept-Language, also in
  workers);
- the timezone: Emulation.setTimezoneOverride in every context (pages, workers, service and
  shared workers). By default the machine's; with a proxy, the one of its exit IP;
- the core count: Emulation.setHardwareConcurrencyOverride in pages, frames and all workers,
  before their first script.

    from stealthwright import fingerprint
    from stealthwright.sync_api import sync_playwright

    fp = fingerprint.generate()
    with sync_playwright() as p:
        browser = p.chromium.launch(**fingerprint.launch_options(fp))

Needs the fingerprint extra: pip install stealthwright[fingerprint]
"""

from __future__ import annotations

import dataclasses
import functools
import hashlib
import http.server
import json
import os
import re
import sys
import tempfile
import threading
import time
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

try:
    from ._browserforge.fingerprints import Fingerprint as _Fingerprint
    from ._browserforge.fingerprints import FingerprintGenerator, NavigatorFingerprint, Screen, ScreenFingerprint, VideoCard
except ModuleNotFoundError as error:  # pragma: no cover
    if error.name != "apify_fingerprint_datapoints":
        raise
    raise ModuleNotFoundError("stealthwright.fingerprint needs the fingerprint extra: pip install stealthwright[fingerprint]",
                              name=error.name) from error

__all__ = ["Fingerprint", "Location", "Machine", "Screen", "chrome_languages", "generate", "launch_args",
           "launch_options", "loads", "locate", "machine"]

PROBE_CACHE_SECONDS = 24 * 3600

# The headers of a navigation typed by the user, in Chrome's order; the values marked None come
# from the probe, Accept-Language from the fingerprint's languages.
NAVIGATION_HEADERS: Tuple[Tuple[str, Optional[str]], ...] = (
    ("sec-ch-ua", None),
    ("sec-ch-ua-mobile", None),
    ("sec-ch-ua-platform", None),
    ("Upgrade-Insecure-Requests", "1"),
    ("User-Agent", None),
    ("Accept", None),
    ("Sec-Fetch-Site", "none"),
    ("Sec-Fetch-Mode", "navigate"),
    ("Sec-Fetch-User", "?1"),
    ("Sec-Fetch-Dest", "document"),
    ("Accept-Encoding", "gzip, deflate, br, zstd"),
    ("Accept-Language", None),
)

# First language of a country, when the IP lookup gives only the country.
COUNTRY_LANGUAGES = {
    "AR": "es-AR", "AT": "de-AT", "AU": "en-AU", "BE": "fr-BE", "BR": "pt-BR", "CA": "en-CA", "CH": "de-CH",
    "CL": "es-CL", "CN": "zh-CN", "CO": "es-CO", "CZ": "cs-CZ", "DE": "de-DE", "DK": "da-DK", "ES": "es-ES",
    "FI": "fi-FI", "FR": "fr-FR", "GB": "en-GB", "GR": "el-GR", "HK": "zh-HK", "HU": "hu-HU", "ID": "id-ID",
    "IE": "en-IE", "IL": "he-IL", "IN": "en-IN", "IT": "it-IT", "JP": "ja-JP", "KR": "ko-KR", "MX": "es-MX",
    "NL": "nl-NL", "NO": "nb-NO", "NZ": "en-NZ", "PH": "en-PH", "PL": "pl-PL", "PT": "pt-PT", "RO": "ro-RO",
    "RU": "ru-RU", "SE": "sv-SE", "SG": "en-SG", "TH": "th-TH", "TR": "tr-TR", "TW": "zh-TW", "UA": "uk-UA",
    "US": "en-US", "VN": "vi-VN", "ZA": "en-ZA",
}


@dataclass
class Fingerprint(_Fingerprint):
    """browserforge's fingerprint, with the timezone and the mode it was drawn for."""

    timezone: Optional[str] = None
    headless: Optional[bool] = None


@dataclass
class Location:
    """Where an IP address is, as an IP lookup service sees it."""

    ip: Optional[str] = None
    country: Optional[str] = None
    timezone: Optional[str] = None
    languages: List[str] = field(default_factory=list)


@dataclass
class Machine:
    """What the real browser shows on this machine, read by machine()."""

    user_agent: str
    user_agent_data: Dict[str, Any]
    platform: str
    headers: Dict[str, str]
    device_memory: Optional[float]
    hardware_concurrency: int
    webgl_vendor: Optional[str]
    webgl_renderer: Optional[str]
    fonts: List[str]
    timezone: str
    languages: List[str]
    max_touch_points: int = 0
    # The primary screen of a headed browser, in CSS pixels (None where it cannot be read).
    screen: Optional[Dict[str, Any]] = None


def host_os() -> str:
    """This machine's operating system, as browserforge names it."""
    if sys.platform == "win32":
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "linux"


def chrome_languages(tag: str) -> List[str]:
    """The languages Chrome announces for a display language: fr-FR → fr-FR, fr, en-US, en."""
    tag = tag.replace("_", "-")
    languages = [tag]
    base = tag.split("-")[0]
    if base != tag:
        languages.append(base)
    if base != "en":
        languages += ["en-US", "en"]
    return languages


def accept_language(languages: Sequence[str]) -> str:
    """The Accept-Language header Chrome sends for these languages."""
    return ",".join(language if index == 0 else f"{language};q={max(0.1, 1 - index / 10):.1f}"
                    for index, language in enumerate(languages))


# --- the probe ---------------------------------------------------------------------------------

PROBE_SCRIPT = """async (fonts) => {
  const hints = await navigator.userAgentData.getHighEntropyValues(
    ["architecture", "bitness", "model", "platformVersion", "uaFullVersion", "fullVersionList"]);
  let vendor = null, renderer = null;
  try {
    const gl = document.createElement("canvas").getContext("webgl");
    const info = gl.getExtension("WEBGL_debug_renderer_info");
    vendor = gl.getParameter(info.UNMASKED_VENDOR_WEBGL);
    renderer = gl.getParameter(info.UNMASKED_RENDERER_WEBGL);
  } catch (e) {}
  const context = document.createElement("canvas").getContext("2d");
  const text = "mmmmmmmmmmlli1WwQq@#";
  const width = (font) => { context.font = `72px ${font}`; return context.measureText(text).width; };
  const bases = ["monospace", "sans-serif", "serif"];
  const baseWidths = bases.map(width);
  const installed = fonts.filter((font) => bases.some((base, i) => width(`'${font}', ${base}`) !== baseWidths[i]));
  return {
    userAgent: navigator.userAgent, hints, platform: navigator.platform, deviceMemory: navigator.deviceMemory ?? null,
    hardwareConcurrency: navigator.hardwareConcurrency, maxTouchPoints: navigator.maxTouchPoints, vendor, renderer,
    fonts: installed, timezone: Intl.DateTimeFormat().resolvedOptions().timeZone, languages: navigator.languages,
  };
}"""


def _parse(value: str) -> Any:
    if value == "*MISSING_VALUE*":
        return None
    if isinstance(value, str) and value.startswith("*STRINGIFIED*"):
        return json.loads(value[len("*STRINGIFIED*"):])
    return value


def _network():
    return FingerprintGenerator.fingerprint_generator_network


@functools.lru_cache(maxsize=None)
def _candidate_fonts() -> Tuple[str, ...]:
    fonts = set()
    for value in _network().nodes_by_name["fonts"].possible_values:
        fonts.update(_parse(value) or [])
    return tuple(sorted(fonts))


def _in_thread(function):
    """Runs function in its own thread: the sync API cannot run inside an asyncio loop."""
    outcome: Dict[str, Any] = {}

    def target():
        try:
            outcome["value"] = function()
        except BaseException as error:  # noqa: BLE001
            outcome["error"] = error

    thread = threading.Thread(target=target, name="stealthwright-probe", daemon=True)
    thread.start()
    thread.join()
    if "error" in outcome:
        raise outcome["error"]
    return outcome["value"]


class _HeaderRecorder(http.server.BaseHTTPRequestHandler):
    headers_seen: List[Tuple[str, str]] = []

    def do_GET(self):  # noqa: N802
        if self.path == "/":  # not the favicon's
            type(self).headers_seen = list(self.headers.items())
        body = b"<!DOCTYPE html><title>probe</title>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def _probe(channel: Optional[str], executable_path: Optional[str]) -> Dict[str, Any]:
    from .sync_api import sync_playwright

    recorder = type("Recorder", (_HeaderRecorder,), {})
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), recorder)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with sync_playwright() as p:
            launch: Dict[str, Any] = {"headless": True}
            if channel:
                launch["channel"] = channel
            if executable_path:
                launch["executable_path"] = executable_path
            browser = p.chromium.launch(**launch)
            try:
                page = browser.new_page()
                page.goto(f"http://localhost:{server.server_address[1]}/")
                values = page.evaluate(PROBE_SCRIPT, list(_candidate_fonts()))
                values["version"] = browser.version
            finally:
                browser.close()
    finally:
        server.shutdown()
        server.server_close()
    values["headers"] = {name: value for name, value in recorder.headers_seen
                         if name.lower() in ("sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "user-agent", "accept")}
    return values


def _windows_screen() -> Optional[Dict[str, Any]]:
    import ctypes
    from ctypes import wintypes

    class MONITORINFO(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.DWORD), ("rcMonitor", wintypes.RECT), ("rcWork", wintypes.RECT),
                    ("dwFlags", wintypes.DWORD)]

    user32, gdi32 = ctypes.windll.user32, ctypes.windll.gdi32
    user32.MonitorFromPoint.restype = wintypes.HMONITOR
    user32.MonitorFromPoint.argtypes = [wintypes.POINT, wintypes.DWORD]
    monitor = user32.MonitorFromPoint(wintypes.POINT(0, 0), 1)  # MONITOR_DEFAULTTOPRIMARY
    info = MONITORINFO(cbSize=ctypes.sizeof(MONITORINFO))
    if not monitor or not user32.GetMonitorInfoW(wintypes.HMONITOR(monitor), ctypes.byref(info)):
        return None
    scale = ctypes.c_int(0)
    try:
        ctypes.windll.shcore.GetScaleFactorForMonitor(wintypes.HMONITOR(monitor), ctypes.byref(scale))
    except OSError:
        pass
    ratio = (scale.value or 100) / 100
    dc = user32.GetDC(0)
    physical_width, physical_height = gdi32.GetDeviceCaps(dc, 118), gdi32.GetDeviceCaps(dc, 117)  # DESKTOPHORZRES/VERTRES
    user32.ReleaseDC(0, dc)
    monitor_rect, work = info.rcMonitor, info.rcWork
    width, height = round(physical_width / ratio), round(physical_height / ratio)
    # The rectangles are in the units of this process (physical or scaled): brought to CSS pixels.
    unit = width / max(1, monitor_rect.right - monitor_rect.left)
    return {
        "width": width, "height": height, "devicePixelRatio": ratio,
        "availLeft": round((work.left - monitor_rect.left) * unit), "availTop": round((work.top - monitor_rect.top) * unit),
        "availWidth": round((work.right - work.left) * unit), "availHeight": round((work.bottom - work.top) * unit),
    }


def _x11_screen() -> Optional[Dict[str, Any]]:
    """The primary monitor (XRandR), its work area (_NET_WORKAREA) and Chrome's scale (Xft.dpi / 96),
    in CSS pixels, as Chrome on X11 (and XWayland) sees them."""
    import ctypes
    import ctypes.util

    if not os.environ.get("DISPLAY"):
        return None
    x11 = ctypes.CDLL(ctypes.util.find_library("X11") or "libX11.so.6")
    x11.XOpenDisplay.restype = ctypes.c_void_p
    x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
    display = x11.XOpenDisplay(None)
    if not display:
        return None
    try:
        for name, restype, argtypes in (
                ("XDefaultScreen", ctypes.c_int, [ctypes.c_void_p]),
                ("XDisplayWidth", ctypes.c_int, [ctypes.c_void_p, ctypes.c_int]),
                ("XDisplayHeight", ctypes.c_int, [ctypes.c_void_p, ctypes.c_int]),
                ("XRootWindow", ctypes.c_ulong, [ctypes.c_void_p, ctypes.c_int]),
                ("XResourceManagerString", ctypes.c_char_p, [ctypes.c_void_p]),
                ("XInternAtom", ctypes.c_ulong, [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]),
                ("XGetWindowProperty", ctypes.c_int, [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_long,
                                                      ctypes.c_long, ctypes.c_int, ctypes.c_ulong,
                                                      ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_int),
                                                      ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_ulong),
                                                      ctypes.POINTER(ctypes.c_void_p)]),
                ("XFree", ctypes.c_int, [ctypes.c_void_p])):
            getattr(x11, name).restype, getattr(x11, name).argtypes = restype, argtypes
        number = x11.XDefaultScreen(display)
        root = x11.XRootWindow(display, number)
        monitor = (0, 0, x11.XDisplayWidth(display, number), x11.XDisplayHeight(display, number))
        with suppress(OSError):
            class XRRMonitorInfo(ctypes.Structure):
                _fields_ = [("name", ctypes.c_ulong), ("primary", ctypes.c_int), ("automatic", ctypes.c_int),
                            ("noutput", ctypes.c_int), ("x", ctypes.c_int), ("y", ctypes.c_int), ("width", ctypes.c_int),
                            ("height", ctypes.c_int), ("mwidth", ctypes.c_int), ("mheight", ctypes.c_int),
                            ("outputs", ctypes.c_void_p)]

            xrandr = ctypes.CDLL(ctypes.util.find_library("Xrandr") or "libXrandr.so.2")
            xrandr.XRRGetMonitors.restype = ctypes.POINTER(XRRMonitorInfo)
            xrandr.XRRGetMonitors.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.POINTER(ctypes.c_int)]
            xrandr.XRRFreeMonitors.argtypes = [ctypes.POINTER(XRRMonitorInfo)]
            count = ctypes.c_int(0)
            monitors = xrandr.XRRGetMonitors(display, root, 1, ctypes.byref(count))
            if monitors and count.value:
                found = [monitors[i] for i in range(count.value)]
                primary = next((m for m in found if m.primary), found[0])
                monitor = (primary.x, primary.y, primary.width, primary.height)
                xrandr.XRRFreeMonitors(monitors)
        work = monitor
        atom = x11.XInternAtom(display, b"_NET_WORKAREA", 1)
        if atom:
            kind, size, items, after = ctypes.c_ulong(), ctypes.c_int(), ctypes.c_ulong(), ctypes.c_ulong()
            data = ctypes.c_void_p()
            if x11.XGetWindowProperty(display, root, atom, 0, 4, 0, 6, ctypes.byref(kind), ctypes.byref(size),
                                      ctypes.byref(items), ctypes.byref(after), ctypes.byref(data)) == 0 and data.value:
                if size.value == 32 and items.value >= 4:  # format 32 comes as C longs
                    x, y, w, h = ctypes.cast(data, ctypes.POINTER(ctypes.c_long))[0:4]
                    left, top = max(x, monitor[0]), max(y, monitor[1])
                    right, bottom = min(x + w, monitor[0] + monitor[2]), min(y + h, monitor[1] + monitor[3])
                    if right > left and bottom > top:
                        work = (left, top, right - left, bottom - top)
                x11.XFree(data)
        resources = (x11.XResourceManagerString(display) or b"").decode("latin-1")
        dpi = next((float(line.split(":", 1)[1]) for line in resources.splitlines()
                    if line.split(":", 1)[0].strip() == "Xft.dpi"), 96.0)
        ratio = round(dpi / 96, 2) if dpi > 0 else 1.0
    finally:
        x11.XCloseDisplay.argtypes = [ctypes.c_void_p]
        x11.XCloseDisplay(display)
    css = lambda value: round(value / ratio)  # noqa: E731
    return {
        "width": css(monitor[2]), "height": css(monitor[3]), "devicePixelRatio": ratio,
        "availLeft": css(work[0] - monitor[0]), "availTop": css(work[1] - monitor[1]),
        "availWidth": css(work[2]), "availHeight": css(work[3]),
    }


def _mac_screen() -> Optional[Dict[str, Any]]:
    """The main display (CoreGraphics, in points as Chrome's CSS pixels, and its backing scale)
    and the visible frame of the first screen (AppKit: without the menu bar and the Dock)."""
    import ctypes
    import ctypes.util
    import platform

    class CGPoint(ctypes.Structure):
        _fields_ = [("x", ctypes.c_double), ("y", ctypes.c_double)]

    class CGSize(ctypes.Structure):
        _fields_ = [("width", ctypes.c_double), ("height", ctypes.c_double)]

    class CGRect(ctypes.Structure):
        _fields_ = [("origin", CGPoint), ("size", CGSize)]

    graphics = ctypes.CDLL(ctypes.util.find_library("CoreGraphics")
                           or "/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics")
    graphics.CGMainDisplayID.restype = ctypes.c_uint32
    graphics.CGDisplayBounds.restype, graphics.CGDisplayBounds.argtypes = CGRect, [ctypes.c_uint32]
    graphics.CGDisplayCopyDisplayMode.restype = ctypes.c_void_p
    graphics.CGDisplayCopyDisplayMode.argtypes = [ctypes.c_uint32]
    for name in ("CGDisplayModeGetPixelWidth", "CGDisplayModeGetWidth"):
        getattr(graphics, name).restype, getattr(graphics, name).argtypes = ctypes.c_size_t, [ctypes.c_void_p]
    graphics.CGDisplayModeRelease.argtypes = [ctypes.c_void_p]
    display = graphics.CGMainDisplayID()
    bounds = graphics.CGDisplayBounds(display)
    ratio = 1.0
    mode = graphics.CGDisplayCopyDisplayMode(display)
    if mode:
        points = graphics.CGDisplayModeGetWidth(mode)
        if points:
            ratio = round(graphics.CGDisplayModeGetPixelWidth(mode) / points, 2)
        graphics.CGDisplayModeRelease(mode)
    frame = visible = bounds
    with suppress(OSError, ValueError):
        objc = ctypes.CDLL(ctypes.util.find_library("objc") or "/usr/lib/libobjc.dylib")
        ctypes.CDLL("/System/Library/Frameworks/AppKit.framework/AppKit")
        objc.objc_getClass.restype, objc.objc_getClass.argtypes = ctypes.c_void_p, [ctypes.c_char_p]
        objc.sel_registerName.restype, objc.sel_registerName.argtypes = ctypes.c_void_p, [ctypes.c_char_p]
        send = ctypes.cast(objc.objc_msgSend, ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p))
        index = ctypes.cast(objc.objc_msgSend, ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                                                 ctypes.c_ulong))
        # A struct of four doubles comes back through memory: objc_msgSend_stret on x86-64.
        stret = objc.objc_msgSend if platform.machine() == "arm64" else objc.objc_msgSend_stret
        rect = ctypes.cast(stret, ctypes.CFUNCTYPE(CGRect, ctypes.c_void_p, ctypes.c_void_p))
        screens = send(objc.objc_getClass(b"NSScreen"), objc.sel_registerName(b"screens"))
        first = index(screens, objc.sel_registerName(b"objectAtIndex:"), 0) if screens else None
        if first:
            frame = rect(first, objc.sel_registerName(b"frame"))
            visible = rect(first, objc.sel_registerName(b"visibleFrame"))
    # AppKit's origin is at the bottom left: the menu bar is a top inset.
    top_inset = (frame.origin.y + frame.size.height) - (visible.origin.y + visible.size.height)
    return {
        "width": round(bounds.size.width), "height": round(bounds.size.height), "devicePixelRatio": ratio,
        "availLeft": round(visible.origin.x - frame.origin.x), "availTop": round(top_inset),
        "availWidth": round(visible.size.width), "availHeight": round(visible.size.height),
    }


def _real_screen() -> Optional[Dict[str, Any]]:
    probe = {"win32": _windows_screen, "darwin": _mac_screen}.get(sys.platform, _x11_screen)
    try:
        screen = probe()
    except (OSError, AttributeError, ValueError, TypeError):
        return None
    if not screen or screen["width"] <= 0 or screen["height"] <= 0 or screen["availWidth"] <= 0:
        return None
    return screen


def _cache_file(channel: Optional[str], executable_path: Optional[str]) -> Path:
    key = "|".join([str(channel), str(executable_path), os.environ.get("STEALTHWRIGHT_BUNDLED_CHROMIUM", ""),
                    sys.platform, str(Path(__file__).stat().st_mtime)])
    return Path(tempfile.gettempdir()) / "stealthwright" / f"machine-{hashlib.sha1(key.encode()).hexdigest()[:20]}.json"


_machines: Dict[Tuple[Optional[str], Optional[str]], Machine] = {}


def machine(channel: Optional[str] = None, executable_path: Optional[str] = None, *, refresh: bool = False) -> Machine:
    """What the browser stealthwright would launch shows on this machine.

    Read by launching it once, headless, on a local page (about 2 s), and kept for a day in
    <temp>/stealthwright/machine-*.json. channel and executable_path as for launch().
    """
    key = (channel, executable_path)
    if not refresh and key in _machines:
        return _machines[key]
    cache = _cache_file(channel, executable_path)
    values = None
    if not refresh:
        try:
            cached = json.loads(cache.read_text(encoding="utf-8"))
            if time.time() - cached["time"] < PROBE_CACHE_SECONDS:
                values = cached["values"]
        except (OSError, ValueError, KeyError):
            pass
    if values is None:
        values = _in_thread(lambda: _probe(channel, executable_path))
        try:
            cache.parent.mkdir(parents=True, exist_ok=True)
            cache.write_text(json.dumps({"time": time.time(), "values": values}), encoding="utf-8")
        except OSError:
            pass
    hints = values["hints"]
    result = Machine(
        user_agent=values["userAgent"],
        user_agent_data={
            "brands": hints.get("brands"), "mobile": hints.get("mobile", False), "platform": hints.get("platform"),
            "architecture": hints.get("architecture"), "bitness": hints.get("bitness"), "model": hints.get("model", ""),
            "platformVersion": hints.get("platformVersion"), "uaFullVersion": hints.get("uaFullVersion"),
            "fullVersionList": hints.get("fullVersionList"),
        },
        platform=values["platform"],
        headers=values["headers"],
        device_memory=values["deviceMemory"],
        hardware_concurrency=values["hardwareConcurrency"],
        webgl_vendor=values["vendor"],
        webgl_renderer=values["renderer"],
        fonts=values["fonts"],
        timezone=values["timezone"],
        languages=values["languages"],
        max_touch_points=values.get("maxTouchPoints", 0),
        screen=_real_screen(),
    )
    _machines[key] = result
    return result


# --- IP location -------------------------------------------------------------------------------

def _requests_proxy(proxy: Dict[str, str]) -> str:
    """A launch() proxy as a proxy URL for requests: credentials in it, and SOCKS5 with the DNS
    resolved by the proxy, as Chrome does."""
    from urllib.parse import quote, urlsplit

    server = proxy["server"] if "://" in proxy["server"] else "http://" + proxy["server"]
    parts = urlsplit(server)
    scheme = "socks5h" if parts.scheme == "socks5" else parts.scheme
    credentials = ""
    if proxy.get("username"):
        credentials = quote(proxy["username"], safe="") + (":" + quote(proxy["password"], safe="") if proxy.get("password") else "") + "@"
    return f"{scheme}://{credentials}{parts.netloc.rsplit('@', 1)[-1]}"


def _locate_ipinfo(proxy: Optional[Dict[str, str]], token: str, timeout: float) -> Location:
    """locate() with IPinfo's API (stealthwright.ipinfo), through the proxy."""
    try:
        from .ipinfo import Handler
    except ImportError as error:
        raise ImportError("locate(token=...) needs IPinfo's library: pip install stealthwright[ipinfo]") from error
    options: Dict[str, Any] = {"timeout": timeout}
    if proxy:
        url = _requests_proxy(proxy)
        options["proxies"] = {"http": url, "https": url}
    data = Handler(token, request_options=options).getDetails().all
    if not data.get("timezone"):
        raise RuntimeError(f"IP lookup failed: ipinfo.io: {data}")
    country = data.get("country")
    primary = COUNTRY_LANGUAGES.get(country or "")
    return Location(ip=data.get("ip"), country=country, timezone=data["timezone"],
                    languages=chrome_languages(primary) if primary else [])


def _locate_maxmind(proxy: Optional[Dict[str, str]], maxmind: Tuple[Union[int, str], str], host: str,
                    timeout: float) -> Location:
    """locate() with MaxMind's GeoIP2 or GeoLite web service (stealthwright.geoip2), through the
    proxy: its City endpoint, for the "me" address."""
    try:
        from .geoip2.webservice import Client
    except ImportError as error:
        raise ImportError("locate(maxmind=...) needs MaxMind's library: pip install stealthwright[geoip2]") from error
    account_id, license_key = maxmind
    with Client(int(account_id), license_key, host=host, timeout=timeout,
                proxy=_requests_proxy(proxy) if proxy else None) as client:
        city = client.city()
    if not city.location.time_zone:
        raise RuntimeError(f"IP lookup failed: {host}: no time zone for {city.traits.ip_address}")
    country = city.country.iso_code
    primary = COUNTRY_LANGUAGES.get(country or "")
    return Location(ip=str(city.traits.ip_address) if city.traits.ip_address else None, country=country,
                    timezone=city.location.time_zone, languages=chrome_languages(primary) if primary else [])


def _maxmind_from_environment() -> Optional[Tuple[str, str]]:
    account_id, license_key = os.environ.get("MAXMIND_ACCOUNT_ID"), os.environ.get("MAXMIND_LICENSE_KEY")
    return (account_id, license_key) if account_id and license_key else None


def locate(proxy: Union[str, Dict[str, str], None] = None, *, channel: Optional[str] = None,
           executable_path: Optional[str] = None, timeout: float = 20, token: Optional[str] = None,
           maxmind: Optional[Tuple[Union[int, str], str]] = None, maxmind_host: Optional[str] = None) -> Location:
    """Where the browser's IP address is, through proxy (a launch() proxy, or "http://host:port").

    With an IPinfo token (token, or the IPINFO_TOKEN environment variable), asks IPinfo's API with
    its library (the ipinfo extra), over the same proxy: no browser is launched. With a MaxMind
    account (maxmind=(account_id, license_key), or the MAXMIND_ACCOUNT_ID and MAXMIND_LICENSE_KEY
    environment variables), asks MaxMind's web service the same way with its library (the geoip2
    extra): the free GeoLite one by default, maxmind_host="geoip.maxmind.com" (or MAXMIND_HOST) for
    the paid GeoIP2 one. A token or account given as argument comes before one of the environment,
    and IPinfo before MaxMind. Without any, asks ipapi.co, then ipinfo.io, from a browser launched
    like the one to come. Either way the lookup sees the IP the sites will see.
    """
    if isinstance(proxy, str):
        proxy = {"server": proxy}
    host = maxmind_host or os.environ.get("MAXMIND_HOST") or "geolite.info"
    if token:
        return _locate_ipinfo(proxy, token, timeout)
    if maxmind:
        return _locate_maxmind(proxy, maxmind, host, timeout)
    if os.environ.get("IPINFO_TOKEN"):
        return _locate_ipinfo(proxy, os.environ["IPINFO_TOKEN"], timeout)
    maxmind = _maxmind_from_environment()
    if maxmind:
        return _locate_maxmind(proxy, maxmind, host, timeout)

    def lookup() -> Location:
        from .sync_api import sync_playwright

        with sync_playwright() as p:
            launch: Dict[str, Any] = {"headless": True}
            if channel:
                launch["channel"] = channel
            if executable_path:
                launch["executable_path"] = executable_path
            if proxy:
                launch["proxy"] = proxy
            browser = p.chromium.launch(**launch)
            try:
                page = browser.new_page()
                errors = []
                for url in ("https://ipapi.co/json/", "https://ipinfo.io/json"):
                    try:
                        response = page.goto(url, timeout=timeout * 1000)
                        data = json.loads(page.inner_text("body")) if response and response.ok else None
                    except Exception as error:  # noqa: BLE001
                        errors.append(f"{url}: {error}")
                        continue
                    if not data or data.get("error") or not data.get("timezone"):
                        errors.append(f"{url}: {data}")
                        continue
                    country = data.get("country_code") or data.get("country")
                    languages = [tag.strip() for tag in (data.get("languages") or "").split(",") if tag.strip()]
                    primary = next((tag for tag in languages if "-" in tag), None) or COUNTRY_LANGUAGES.get(country or "")
                    return Location(ip=data.get("ip"), country=country, timezone=data["timezone"],
                                    languages=chrome_languages(primary) if primary else [])
                raise RuntimeError("IP lookup failed: " + "; ".join(errors))
            finally:
                browser.close()

    return _in_thread(lookup)


# --- the draw ----------------------------------------------------------------------------------

def _closest_user_agent(real: str) -> Optional[str]:
    """The user agent of the network closest to the real one: same platform, nearest Chrome."""
    match = re.match(r"^(Mozilla/5\.0 \([^)]*\)) AppleWebKit/537\.36 \(KHTML, like Gecko\) Chrome/(\d+)\.", real)
    if not match:
        return None
    prefix, major = match.group(1), int(match.group(2))
    pattern = re.compile(re.escape(prefix) + r" AppleWebKit/537\.36 \(KHTML, like Gecko\) Chrome/(\d+)\.0\.0\.0 Safari/537\.36$")
    candidates = []
    for value in _network().nodes_by_name["userAgent"].possible_values:
        found = pattern.match(value)
        if found:
            candidates.append((abs(int(found.group(1)) - major), -int(found.group(1)), value))
    return min(candidates)[2] if candidates else None


def _screen_values(predicate) -> List[str]:
    return [value for value in _network().nodes_by_name["screen"].possible_values
            if isinstance(_parse(value), dict) and predicate(_parse(value))]


def _draw(constraints: List[Tuple[str, List[str]]], user_agent: Optional[str]) -> Dict[str, Any]:
    """A sample that meets as many constraints as possible: the last ones are dropped first."""
    network = _network()
    constraints = [(name, values) for name, values in constraints if values]
    base = {"userAgent": (user_agent,)} if user_agent else {}
    while True:
        sample = network.generate_consistent_sample_when_possible({**base, **dict(constraints)})
        if sample is not None:
            return sample
        if constraints:
            constraints.pop()
        elif base:
            base = {}
        else:  # pragma: no cover
            raise ValueError("browserforge could not draw a fingerprint")


def generate(*, headless: bool = True, locale: Union[str, Sequence[str], None] = None, timezone: Optional[str] = None,
             proxy: Union[str, Dict[str, str], None] = None, screen: Optional[Screen] = None, strict: bool = False,
             channel: Optional[str] = None, executable_path: Optional[str] = None,
             ipinfo_token: Optional[str] = None, maxmind: Optional[Tuple[Union[int, str], str]] = None,
             maxmind_host: Optional[str] = None) -> Fingerprint:
    """Draws a fingerprint of the browser stealthwright launches with channel / executable_path.

    The user agent, client hints, headers, GPU, memory and fonts are the real ones; the screen too
    with headless=False (on Windows). The screen of a headless browser, the window, the core count,
    the languages and the timezone are drawn or chosen:

    locale: the languages to announce, a tag ("de-DE", completed as Chrome does) or a list (taken
    as is). timezone: an IANA name ("Europe/Berlin"). By default those of the proxy's exit IP when
    proxy is given (looked up with locate(); ipinfo_token, maxmind, maxmind_host: the IPinfo token
    or MaxMind account it uses, see locate()),
    else the machine's.
    screen: Screen(min_width=..., max_width=..., min_height=..., max_height=...) bounds, headless.
    strict: raise when the screen bounds cannot be met instead of loosening them.
    """
    real = machine(channel, executable_path)
    location = (locate(proxy, channel=channel, executable_path=executable_path, token=ipinfo_token,
                       maxmind=maxmind, maxmind_host=maxmind_host) if proxy else None)
    if locale is not None:
        languages = chrome_languages(locale) if isinstance(locale, str) else list(locale)
    else:
        languages = (location.languages if location and location.languages else None) or list(real.languages)
    timezone = timezone or (location.timezone if location else None) or real.timezone

    constraints: List[Tuple[str, List[str]]] = []
    real_screen = None if headless else real.screen
    if real_screen:
        constraints.append(("screen", _screen_values(lambda s: s.get("width") == real_screen["width"] and s.get("height") == real_screen["height"]
                                                     and float(s.get("devicePixelRatio") or 1) == real_screen["devicePixelRatio"])
                            or _screen_values(lambda s: s.get("width") == real_screen["width"] and s.get("height") == real_screen["height"])))
    elif screen and screen.is_set():
        values = _screen_values(lambda s: FingerprintGenerator._is_screen_within_constraints("*STRINGIFIED*" + json.dumps(s), screen))
        if not values and strict:
            raise ValueError("No screen within the bounds")
        constraints.append(("screen", values))
    memory = real.device_memory
    constraints.append(("deviceMemory", [v for v in _network().nodes_by_name["deviceMemory"].possible_values
                                         if _parse(v) is not None and memory is not None and float(_parse(v)) == float(memory)]))
    cards = _network().nodes_by_name["videoCard"].possible_values
    renderer = real.webgl_renderer or ""
    vendor_prefix = renderer.split(",")[0] if renderer.startswith("ANGLE (") else renderer
    constraints.append(("videoCard", [v for v in cards if (_parse(v) or {}).get("renderer") == renderer]
                        or [v for v in cards if vendor_prefix and str((_parse(v) or {}).get("renderer", "")).startswith(vendor_prefix)]))
    real_fonts = set(real.fonts)
    constraints.append(("fonts", [v for v in _network().nodes_by_name["fonts"].possible_values if set(_parse(v) or []) == real_fonts]))

    sample = _draw(constraints, _closest_user_agent(real.user_agent))
    for name in list(sample):
        sample[name] = _parse(sample[name])
    sample["languages"] = languages
    headers = {}
    for name, value in NAVIGATION_HEADERS:
        if name == "Accept-Language":
            value = accept_language(languages)
        elif value is None:
            value = next((v for k, v in real.headers.items() if k.lower() == name.lower()), None)
        if value is not None:
            headers[name] = value
    drawn = FingerprintGenerator._transform_fingerprint(sample, headers, False, False)
    fp = Fingerprint(**{f.name: getattr(drawn, f.name) for f in dataclasses.fields(_Fingerprint)},
                     timezone=timezone, headless=headless)

    navigator = fp.navigator
    navigator.userAgent = real.user_agent
    navigator.appVersion = real.user_agent.removeprefix("Mozilla/")
    navigator.userAgentData = real.user_agent_data
    navigator.platform = real.platform
    navigator.deviceMemory = real.device_memory
    navigator.maxTouchPoints = real.max_touch_points
    fp.videoCard = VideoCard(renderer=real.webgl_renderer, vendor=real.webgl_vendor) if real.webgl_renderer else None
    fp.fonts = list(real.fonts)
    if real_screen:
        s = fp.screen
        for name, value in real_screen.items():
            setattr(s, name, value)
        s.outerWidth = min(int(s.outerWidth or s.availWidth), s.availWidth)
        s.outerHeight = min(int(s.outerHeight or s.availHeight), s.availHeight)
    return fp


def loads(data: Union[str, bytes, Dict[str, Any]]) -> Fingerprint:
    """A fingerprint saved with fp.dumps(), to show the same one again."""
    values = dict(json.loads(data) if isinstance(data, (str, bytes)) else data)
    fields = {f.name for f in dataclasses.fields(Fingerprint)}
    values = {k: v for k, v in values.items() if k in fields}
    values["screen"] = ScreenFingerprint(**values["screen"])
    values["navigator"] = NavigatorFingerprint(**values["navigator"])
    if values.get("videoCard"):
        values["videoCard"] = VideoCard(**values["videoCard"])
    for name in fields - values.keys():
        values[name] = None
    return Fingerprint(**values)


# --- applying it -------------------------------------------------------------------------------

def _window_args(screen: ScreenFingerprint) -> List[str]:
    avail_left, avail_top = int(screen.availLeft or 0), int(screen.availTop or 0)
    avail_width = int(screen.availWidth or screen.width)
    avail_height = int(screen.availHeight or screen.height)
    window_width = min(int(screen.outerWidth or avail_width), avail_width)
    window_height = min(int(screen.outerHeight or avail_height), avail_height)
    x = min(max(int(screen.screenX or 0), avail_left), avail_left + avail_width - window_width)
    return [f"--window-position={x},{avail_top}", f"--window-size={window_width},{window_height}"]


def _screen_args(screen: ScreenFingerprint) -> List[str]:
    ratio = float(screen.devicePixelRatio or 1)
    width, height = int(screen.width), int(screen.height)
    avail_left, avail_top = int(screen.availLeft or 0), int(screen.availTop or 0)
    avail_width = min(int(screen.availWidth or width), width - avail_left)
    avail_height = min(int(screen.availHeight or height), height - avail_top)
    work_area = {
        "Left": avail_left,
        "Top": avail_top,
        "Right": width - avail_left - avail_width,
        "Bottom": height - avail_top - avail_height,
    }

    def physical(value: float) -> int:
        return round(value * ratio)

    info = f"0,0 {physical(width)}x{physical(height)}"
    if ratio != 1:
        info += f" devicePixelRatio={ratio:g}"
    if screen.colorDepth and int(screen.colorDepth) != 24:
        info += f" colorDepth={int(screen.colorDepth)}"
    info += "".join(f" workArea{side}={physical(size)}" for side, size in work_area.items() if size > 0)
    return [f"--screen-info={{{info}}}"]


def launch_args(fp: Fingerprint, *, headless: Optional[bool] = None) -> List[str]:
    """The Chrome arguments that apply fp. headless defaults to the mode fp was drawn for.

    In headless mode the screen is fp's; in headed mode the real one stays, and only the window
    takes fp's place and size (with no_viewport=True, the pages follow it).
    """
    if headless is None:
        headless = fp.headless is not False
    navigator = fp.navigator
    languages = [language.strip() for language in navigator.languages or [navigator.language]]
    args = [f"--lang={languages[0]}", f"--accept-lang={','.join(languages)}"]
    if navigator.hardwareConcurrency:
        args.append(f"--stealthwright-hardware-concurrency={int(navigator.hardwareConcurrency)}")
    if getattr(fp, "timezone", None):
        args.append(f"--stealthwright-timezone={fp.timezone}")
    if headless:
        args += _screen_args(fp.screen)
    args += _window_args(fp.screen)
    return args


def launch_options(fp: Optional[Fingerprint] = None, *, headless: Optional[bool] = None, args: Sequence[str] = (),
                   **options: Any) -> Dict[str, Any]:
    """Options for launch() or launch_persistent_context() that apply fp (a new one by default).

    headless defaults to the mode fp was drawn for. Arguments in args come after the
    fingerprint's, and win over them.
    """
    if fp is None:
        fp = generate(headless=headless is not False, channel=options.get("channel"),
                      executable_path=options.get("executable_path"), proxy=options.get("proxy"))
    if headless is None:
        headless = fp.headless is not False
    return {**options, "headless": headless, "args": [*launch_args(fp, headless=headless), *args]}
