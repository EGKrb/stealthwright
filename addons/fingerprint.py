"""Realistic fingerprints, applied the native way.

browserforge (vendored, Apache-2.0) draws a fingerprint from the statistics of real visitors:
a Chrome on the operating system of this machine, on a desktop. stealthwright applies only what
Chrome itself lets set, with no script in the page:

- the screen (size, pixel ratio, work area without the taskbar), and the window's place and
  size on it: in headless mode only, with --screen-info, --window-position and --window-size.
  A headed browser keeps the real screen and window.
- the languages: --lang and --accept-lang (navigator.language(s), Intl, Accept-Language, also
  in workers).
- the core count: navigator.hardwareConcurrency, by CDP in pages, frames, workers and service
  workers.

The user agent, its client hints, the GPU, the memory, the fonts, the codecs and the timezone
stay those of the real browser and machine: a fingerprint that says otherwise is what detection
looks for.

    from stealthwright import fingerprint
    from stealthwright.sync_api import sync_playwright

    fp = fingerprint.generate()
    with sync_playwright() as p:
        browser = p.chromium.launch(**fingerprint.launch_options(fp, headless=True))

Needs the fingerprint extra: pip install stealthwright[fingerprint]
"""

from __future__ import annotations

import dataclasses
import json
import os
import sys
from typing import Any, Dict, List, Optional, Sequence, Union

try:
    from ._browserforge.fingerprints import Fingerprint, NavigatorFingerprint, Screen, ScreenFingerprint, VideoCard
except ModuleNotFoundError as error:  # pragma: no cover
    if error.name != "apify_fingerprint_datapoints":
        raise
    raise ModuleNotFoundError("stealthwright.fingerprint needs the fingerprint extra: pip install stealthwright[fingerprint]",
                              name=error.name) from error

__all__ = ["Fingerprint", "Screen", "generate", "launch_args", "launch_options", "loads", "host_languages"]

_generator = None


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


def host_languages() -> List[str]:
    """The languages Chrome announces on this machine by default, from its display language."""
    tag = None
    if sys.platform == "win32":
        import ctypes

        buffer = ctypes.create_unicode_buffer(85)
        kernel32 = ctypes.windll.kernel32
        if kernel32.LCIDToLocaleName(kernel32.GetUserDefaultUILanguage(), buffer, len(buffer), 0):
            tag = buffer.value
    else:
        for variable in ("LC_ALL", "LC_MESSAGES", "LANG"):
            value = os.environ.get(variable, "").split(".")[0].split("@")[0]
            if value and value not in ("C", "POSIX"):
                tag = value
                break
    return chrome_languages(tag) if tag else ["en-US", "en"]


def generate(*, locale: Union[str, Sequence[str], None] = None, screen: Optional[Screen] = None,
             strict: bool = False) -> Fingerprint:
    """Draws a fingerprint of Chrome on this machine's operating system, on a desktop.

    locale: the languages to announce, a tag ("de-DE", completed as Chrome does) or a list
    (taken as is). By default those of this machine, which go with its timezone and usually
    its IP address.
    screen: Screen(min_width=..., max_width=..., min_height=..., max_height=...) bounds.
    strict: raise when the bounds cannot be met instead of loosening them.
    """
    global _generator
    if locale is None:
        languages = host_languages()
    elif isinstance(locale, str):
        languages = chrome_languages(locale)
    else:
        languages = list(locale)
    if _generator is None:
        from ._browserforge.fingerprints import FingerprintGenerator

        _generator = FingerprintGenerator()
    fp = _generator.generate(browser="chrome", os=host_os(), device="desktop", locale=languages,
                             screen=screen, strict=strict)
    # browserforge takes them back from its Accept-Language header, with the spaces after the commas.
    fp.navigator.languages = [language.strip() for language in fp.navigator.languages]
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

    window_width = min(int(screen.outerWidth or avail_width), avail_width)
    window_height = min(int(screen.outerHeight or avail_height), avail_height)
    x = min(max(int(screen.screenX or 0), avail_left), avail_left + avail_width - window_width)
    return [f"--screen-info={{{info}}}", f"--window-position={x},{avail_top}", f"--window-size={window_width},{window_height}"]


def launch_args(fp: Fingerprint, *, headless: bool = True) -> List[str]:
    """The Chrome arguments that apply fp: the screen and window in headless mode only."""
    navigator = fp.navigator
    languages = [language.strip() for language in navigator.languages or [navigator.language]]
    args = [f"--lang={languages[0]}", f"--accept-lang={','.join(languages)}"]
    if navigator.hardwareConcurrency:
        args.append(f"--stealthwright-hardware-concurrency={int(navigator.hardwareConcurrency)}")
    if headless:
        args += _screen_args(fp.screen)
    return args


def launch_options(fp: Optional[Fingerprint] = None, *, headless: bool = True, args: Sequence[str] = (),
                   **options: Any) -> Dict[str, Any]:
    """Options for launch() or launch_persistent_context() that apply fp (a new one by default).

    Arguments in args come after the fingerprint's, and win over them.
    """
    if fp is None:
        fp = generate()
    return {**options, "headless": headless, "args": [*launch_args(fp, headless=headless), *args]}
