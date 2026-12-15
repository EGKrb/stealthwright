# stealthwright

**English** | [Français](README.fr.md) (complete documentation)

Playwright for Python with a driver that automation detection does not see: Chromium first, Firefox
and WebKit too. It is used like Playwright; only the import changes.

```py
from stealthwright.sync_api import sync_playwright

with sync_playwright() as p:
    browser = p.chromium.launch(channel="chrome", headless=False)
    page = browser.new_page()
    page.goto("https://example.com")
    print(page.evaluate("document.title"))
    browser.close()
```

It has the same purpose as patchright, but is independent of it. The builder takes the official
`playwright` wheel from PyPI, patches its Node driver and its Python client, and writes a
`stealthwright` wheel, which installs next to Playwright without conflict.

stealthwright is not affiliated with Microsoft or the Playwright project. Use it on sites you are
allowed to automate.

## Install

Download the wheel of your system from the [releases](https://github.com/EGKrb/stealthwright/releases)
(Windows x64 or Linux x86_64, Python 3.10 or later), then:

```sh
pip install stealthwright-1.66.0-py3-none-win_amd64.whl
stealthwright install chrome        # or: chromium, firefox, webkit
```

The optional modules need extras: `pip install "stealthwright-1.66.0-py3-none-win_amd64.whl[fingerprint,http]"`
(`fingerprint`, `http`, `ipinfo`, `geoip2`, `apscheduler`).

## Build

```sh
python -m builder                                                   # latest Playwright, this platform
python -m builder --playwright 1.66.0 --platform manylinux1_x86_64
python -m builder --no-mubeng                                       # without Go
python -m builder --post 1                                          # 1.66.0.post1: a later build, same Playwright
```

The builder needs Python 3.10 or later and, for mubeng, [Go](https://go.dev/dl/). Each patch is
anchored in a given module of the driver: if a Playwright version moves the code, the build stops with
the name of the patch instead of writing a half-patched driver.

The internal names of the bindings are drawn at random for each build. The wheels of a release have
the same ones for everybody: **build your own wheel to have names of your own.**

## What is patched

- `Runtime.enable` is never sent: the driver creates and finds the execution contexts another way, in
  pages, iframes, workers and service workers.
- `navigator.webdriver`, the automation switches and the features Playwright turns off.
- WebRTC no longer gives pages the address of the machine from behind a proxy (Chrome and Firefox).
- `HeadlessChrome` in the user agent and Client Hints, service workers included, and the
  1280x720 screen and window of the headless mode.
- The `__playwright__binding__` globals, and the traces of exposed functions and init scripts.
- `page.evaluate()` runs in an isolated world by default; `isolated_context=False` reads the
  variables of the page.
- Console and page errors go through the `Console` and `Debugger` domains, only while a listener is
  attached.
- Firefox and WebKit: `navigator.webdriver`, the cost of the console, the default viewport and more.

## What comes with it

| Module | Purpose | Built on |
| --- | --- | --- |
| `stealthwright.fingerprint` | Realistic fingerprints that fit the real machine and the proxy's location, applied without any script in the page | browserforge |
| `stealthwright.http` | HTTP requests with the browser's TLS, headers, cookies and cache; HTTP/3; rate limits | curl_cffi, PyrateLimiter |
| `stealthwright.proxies` | A pool of proxies: checks which ones answer and where they are, gives one to each context | mubeng |
| `stealthwright.tasks` | Browser jobs in a task queue | huey |
| `stealthwright.schedules` | Scheduled browser jobs | APScheduler |
| `stealthwright.ipinfo`, `stealthwright.geoip2` | IP location | IPinfo, MaxMind |

## Results

On 2026-12-12 with Chrome 158 on Windows, headed and headless: Cloudflare challenges of
scrapingcourse.com passed, leboncoin.fr (DataDome) loaded, BrowserScan "Normal", Fingerprint "Not
detected", rebrowser-bot-detector all green, CreepJS 0% headless. Original Playwright is blocked by
Cloudflare and detected by the others. Detection changes all the time: these results are those of
that day.

Chrome is the most discreet, then Firefox. Cloudflare still blocks headless Firefox and WebKit, and
WebKit on Linux is still seen as headless. The
[French README](README.fr.md#limites) lists every limit.

## Tests

```sh
uv venv .venv-test
uv pip install --python .venv-test pytest pytest-timeout playwright==1.66.0 apify_fingerprint_datapoints curl_cffi "requests[socks]" cachetools aiohttp maxminddb tzlocal dist/stealthwright-*.whl
.venv-test/Scripts/python -m pytest
```

They need Google Chrome, or `STEALTHWRIGHT_TEST_CHANNEL=chromium`.

## Licence

Apache-2.0. The wheel contains Playwright (Apache-2.0, Microsoft), modified as described above, and
Node.js. It also contains browserforge, IPinfo's and MaxMind's Python libraries and mubeng (Apache-2.0),
and PyrateLimiter, huey and APScheduler (MIT). Their sources are in `vendor/`, each with its licence
and a `VENDORED.md` that says what the builder changes; the licences are in the wheel too.
