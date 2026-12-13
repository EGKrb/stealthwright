"""HTTP requests that look like the browser's, with curl_cffi.

curl_cffi (MIT, lexiforest) sends requests with the TLS and HTTP/2 fingerprint of a real Chrome
(curl-impersonate). A Session of this module adds what makes them the browser's own:

- the impersonation target closest to the real Chrome (same JA4 and HTTP/2 fingerprint);
- the browser's headers (user agent, client hints, Accept, Accept-Language), taken from a browser
  context or from a stealthwright.fingerprint fingerprint, in the order Chrome sends them for a
  navigation, a form or a fetch(), with Sec-Fetch-*, Referer, Origin and Priority as Chrome sets
  them;
- the cookies of the browser context, both ways: a cookie the browser got (a Cloudflare
  cf_clearance, a session) goes with the requests, and one the requests get is in the browser;
- redirects followed as Chrome does (method, cookies at each hop);
- an HTTP cache like Chrome's (RFC 9111, private), in memory or on disk: fresh responses served
  from it, stale ones revalidated with If-None-Match / If-Modified-Since, or served and
  revalidated in the background within stale-while-revalidate, fetch()'s cache modes;
- HTTP/3 as Chrome uses it: HTTP/2 first; for an origin that announced h3 in Alt-Svc (on its
  port or another), a QUIC handshake in the background while requests stay on the open
  connection, then QUIC, with Chrome's QUIC fingerprint; TCP while QUIC fails;
- with page=, the request is sent by the browser itself (fetch() in that page): its cache, its
  connections and its cookies, exactly.

    from stealthwright.http import Session

    page.goto("https://site.example/")              # the browser gets past the challenge
    with Session(context, proxy=proxy) as http:     # the same proxy as the browser, if any
        data = http.get("https://site.example/api/items", mode="fetch",
                        referer="https://site.example/").json()

Needs the http extra: pip install stealthwright[http]
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json as jsonlib
import os
import re
import threading
import time
import warnings
from collections import OrderedDict
from contextlib import suppress
from datetime import timezone
from email.utils import parsedate_to_datetime
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union
from urllib.parse import quote, urlencode, urljoin, urlsplit

try:
    from curl_cffi import Curl
    from curl_cffi import requests as curl_requests
    from curl_cffi.const import CurlOpt
    from curl_cffi.requests import impersonate as curl_impersonate
except ModuleNotFoundError as error:  # pragma: no cover
    if error.name != "curl_cffi":
        raise
    raise ModuleNotFoundError("stealthwright.http needs the http extra: pip install stealthwright[http]",
                              name=error.name) from error

# The header order is passed as an extra fingerprint on top of the impersonation: expected here.
warnings.filterwarnings("ignore", message="Extra fingerprints were altered after impersonated version was set")
# On Windows, Playwright's async API needs the Proactor loop (for its driver process): curl_cffi
# then runs its sockets in a selector thread, and its advice to change the loop would stop
# Playwright.
warnings.filterwarnings("ignore", message=r"\s*Proactor event loop does not implement add_reader")

__all__ = ["AltSvc", "AsyncSession", "BrowserResponse", "HttpCache", "Identity", "Session", "impersonate_target"]

REDIRECTS = (301, 302, 303, 307, 308)
SUPPRESS = "\0suppress"
PROBE_URL = "https://stealthwright.invalid/"
NAVIGATION_ACCEPT = ("text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,"
                     "application/signed-exchange;v=b3;q=0.7")

# Chrome's header order, measured on its HTTP/2 frames (Chrome 158). "extra" is where the
# headers of the caller go, as Chrome puts those of a page.
NAVIGATE_ORDER = ("Pragma", "Cache-Control", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "Upgrade-Insecure-Requests",
                  "Content-Type", "extra", "User-Agent", "Origin", "Accept", "Sec-Fetch-Site", "Sec-Fetch-Mode",
                  "Sec-Fetch-User", "Sec-Fetch-Dest", "Referer", "Accept-Encoding", "Accept-Language", "Cookie",
                  "If-None-Match", "If-Modified-Since", "Priority")
FETCH_ORDER = ("Pragma", "Cache-Control", "sec-ch-ua-platform", "User-Agent", "sec-ch-ua", "Content-Type", "extra", "sec-ch-ua-mobile", "Accept",
               "Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest", "Referer", "Accept-Encoding",
               "Accept-Language", "Cookie", "If-None-Match", "If-Modified-Since", "Priority")
# Chrome's QUIC handshake: first packet number 1, no client connection ID, 8-byte server ID
# (curl's defaults are 0 and 20 bytes). Unused over TCP.
QUIC_OPTIONS = {CurlOpt.QUIC_CID_LENGTH: "webkit", CurlOpt.QUIC_INITIAL_PACKET_NUMBER: 1}
HTTP3 = 30  # CURL_HTTP_VERSION_3, as Response.http_version gives it
# The background QUIC handshake may take this long (Chrome: 10 s before the crypto handshake).
QUIC_PROBE_TIMEOUT = 10.0
# Once QUIC worked for an origin, a request waits for a new QUIC handshake at most 4 times the
# first one (within these bounds) before it goes over TCP, as Chrome delays its TCP job.
QUIC_FALLBACK = (0.3, 2.0)
CACHE_MODES = ("default", "no-store", "reload", "no-cache", "force-cache")
SAFE_METHODS = ("GET", "HEAD", "OPTIONS", "TRACE")
# Second-level labels under which registrable domains sit one label deeper (co.uk, com.au...).
SECOND_LEVELS = {"ac", "co", "com", "edu", "gov", "go", "ne", "net", "or", "org"}


def accept_language(languages: Sequence[str]) -> str:
    """The Accept-Language header Chrome sends for these languages."""
    return ",".join(language if index == 0 else f"{language};q={max(0.1, 1 - index / 10):.1f}"
                    for index, language in enumerate(languages))


def impersonate_target(user_agent: str) -> str:
    """The curl_cffi target closest to the Chrome of this user agent: the newest not after it."""
    match = re.search(r"Chrome/(\d+)", user_agent)
    major = int(match.group(1)) if match else 10_000
    mac = "Macintosh" in user_agent
    targets = []
    for name in getattr(curl_impersonate.BrowserTypeLiteral, "__args__", ()):
        found = re.fullmatch(r"chrome(\d+)(a?)(_macos)?", name)
        if found:
            version = int(found.group(1))
            same_os = bool(found.group(3)) == mac
            targets.append((version <= major, version if version <= major else -version, same_os, name))
    if not targets:
        return "chrome"
    return max(targets)[3]


class Identity:
    """The headers that make a request the browser's."""

    def __init__(self, user_agent: str, sec_ch_ua: str, sec_ch_ua_mobile: str, sec_ch_ua_platform: str,
                 accept: str, accept_language: str):
        self.user_agent = user_agent
        self.sec_ch_ua = sec_ch_ua
        self.sec_ch_ua_mobile = sec_ch_ua_mobile
        self.sec_ch_ua_platform = sec_ch_ua_platform
        self.accept = accept
        self.accept_language = accept_language

    @classmethod
    def from_headers(cls, headers: Mapping[str, str]) -> "Identity":
        values = {name.lower(): value for name, value in headers.items()}
        return cls(values["user-agent"], values.get("sec-ch-ua", ""), values.get("sec-ch-ua-mobile", "?0"),
                   values.get("sec-ch-ua-platform", ""), values.get("accept") or NAVIGATION_ACCEPT,
                   values.get("accept-language", "en-US,en;q=0.9"))

    @classmethod
    def from_fingerprint(cls, fp: Any) -> "Identity":
        return cls.from_headers(fp.headers)

    def __repr__(self):
        return f"Identity({self.user_agent!r}, {self.accept_language!r})"


def _probe_handler(seen: Dict[str, Any]):
    def handle(route):
        seen.update(route.request.headers)
        route.fulfill(status=200, content_type="text/html", body="<!DOCTYPE html><title></title>")
    return handle


def _identity_from_probe(headers: Dict[str, str], languages: Sequence[str]) -> Identity:
    headers = dict(headers)
    headers.setdefault("accept-language", accept_language(languages))
    return Identity.from_headers(headers)


# --- sites, origins, referers -------------------------------------------------------------------

def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def _site(host: str) -> str:
    labels = (host or "").lower().rstrip(".").split(".")
    if len(labels) <= 2 or re.fullmatch(r"[\d.]+|\[.*\]", host or ""):
        return ".".join(labels)
    if len(labels[-1]) == 2 and labels[-2] in SECOND_LEVELS:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def fetch_site(url: str, initiator: Optional[str]) -> str:
    """Sec-Fetch-Site of a request to url from a page at initiator (None: typed by the user)."""
    if not initiator:
        return "none"
    target, source = urlsplit(url), urlsplit(initiator)
    if _origin(url) == _origin(initiator):
        return "same-origin"
    if target.scheme == source.scheme and _site(target.hostname or "") == _site(source.hostname or ""):
        return "same-site"
    return "cross-site"


def referer_header(url: str, referer: Optional[str]) -> Optional[str]:
    """The Referer Chrome sends by default (strict-origin-when-cross-origin)."""
    if not referer:
        return None
    if urlsplit(referer).scheme == "https" and urlsplit(url).scheme != "https":
        return None
    if _origin(url) == _origin(referer):
        return referer.split("#")[0]
    return _origin(referer) + "/"


# --- cookies -------------------------------------------------------------------------------------

def parse_set_cookie(header: str, url: str) -> Optional[Dict[str, Any]]:
    """A Set-Cookie header as a Playwright cookie (domain with a dot for a domain cookie)."""
    parts = [part.strip() for part in header.split(";")]
    if not parts or "=" not in parts[0]:
        return None
    name, value = (item.strip() for item in parts[0].split("=", 1))
    if not name:
        return None
    request = urlsplit(url)
    path = request.path or "/"
    cookie: Dict[str, Any] = {"name": name, "value": value, "domain": request.hostname or "",
                              "path": path[: path.rfind("/")] or "/", "expires": -1, "httpOnly": False,
                              "secure": False, "sameSite": "Lax"}
    max_age = None
    for attribute in parts[1:]:
        key, _, attribute_value = attribute.partition("=")
        key, attribute_value = key.strip().lower(), attribute_value.strip()
        if key == "domain" and attribute_value:
            domain = attribute_value.lstrip(".").lower()
            host = (request.hostname or "").lower()
            if host != domain and not host.endswith("." + domain):
                return None
            cookie["domain"] = "." + domain
        elif key == "path" and attribute_value.startswith("/"):
            cookie["path"] = attribute_value
        elif key == "expires" and max_age is None:
            try:
                cookie["expires"] = parsedate_to_datetime(attribute_value).timestamp()
            except (TypeError, ValueError):
                pass
        elif key == "max-age":
            try:
                max_age = int(attribute_value)
                cookie["expires"] = time.time() + max_age if max_age > 0 else 0
            except ValueError:
                pass
        elif key == "secure":
            cookie["secure"] = True
        elif key == "httponly":
            cookie["httpOnly"] = True
        elif key == "samesite" and attribute_value.lower() in ("strict", "lax", "none"):
            cookie["sameSite"] = attribute_value.capitalize()
    return cookie


def _matches(cookie: Mapping[str, Any], url: str) -> bool:
    parts = urlsplit(url)
    host, path = (parts.hostname or "").lower(), parts.path or "/"
    domain = str(cookie["domain"]).lower()
    if domain.startswith("."):
        if host != domain[1:] and not host.endswith(domain):
            return False
    elif host != domain:
        return False
    cookie_path = cookie.get("path") or "/"
    if path != cookie_path and not (path.startswith(cookie_path) and (cookie_path.endswith("/") or path[len(cookie_path)] == "/")):
        return False
    if cookie.get("secure") and parts.scheme != "https" and host not in ("localhost", "127.0.0.1"):
        return False
    expires = cookie.get("expires", -1)
    return expires is None or expires < 0 or expires > time.time()


def cookie_header(cookies: Sequence[Mapping[str, Any]]) -> Optional[str]:
    """The Cookie header, in Chrome's order: longest path first."""
    ordered = sorted(cookies, key=lambda c: -len(c.get("path") or "/"))
    return "; ".join(f"{c['name']}={c['value']}" for c in ordered) or None


class CookieJar:
    """The cookies of a Session without a browser context."""

    def __init__(self):
        self._cookies: Dict[Tuple[str, str, str], Dict[str, Any]] = {}

    def for_url(self, url: str) -> List[Dict[str, Any]]:
        return [c for c in self._cookies.values() if _matches(c, url)]

    def add(self, cookies: Sequence[Dict[str, Any]]) -> None:
        for cookie in cookies:
            key = (cookie["domain"].lower(), cookie["path"], cookie["name"])
            if cookie.get("expires", -1) == 0 or 0 <= cookie.get("expires", -1) < time.time():
                self._cookies.pop(key, None)
            else:
                self._cookies[key] = cookie

    def __iter__(self):
        return iter(list(self._cookies.values()))

    def __len__(self):
        return len(self._cookies)


def _to_context_cookies(cookies: Sequence[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Cookies to add to a browser context, and cookies to remove from it."""
    add, remove = [], []
    for cookie in cookies:
        expires = cookie.get("expires", -1)
        if expires == 0 or 0 <= expires < time.time():
            remove.append(cookie)
            continue
        cookie = dict(cookie)
        if cookie.get("sameSite") == "None" and not cookie.get("secure"):
            continue  # Chrome refuses it too
        add.append(cookie)
    return add, remove


# --- HTTP cache ----------------------------------------------------------------------------------

# Statuses a response may be cached for without an explicit lifetime (RFC 9110 15.1).
HEURISTIC_STATUSES = {200, 203, 204, 300, 301, 308, 404, 405, 410, 414, 501}
# Headers a 304 does not update (RFC 9111 3.2), and those the cache never keeps (as Chrome).
NOT_UPDATED = {"content-length", "content-encoding", "transfer-encoding", "content-range", "set-cookie"}


def _directives(values: Sequence[Optional[str]]) -> Dict[str, Optional[str]]:
    """Cache-Control directives, by lowercase name."""
    directives: Dict[str, Optional[str]] = {}
    for value in values:
        for part in (value or "").split(","):
            name, has_argument, argument = part.strip().partition("=")
            if name:
                directives[name.lower()] = argument.strip().strip('"') if has_argument else None
    return directives


def _seconds(value: Optional[str]) -> Optional[int]:
    try:
        return max(0, int(value)) if value is not None else None
    except ValueError:
        return None


def _http_date(value: Optional[str]) -> Optional[float]:
    try:
        parsed = parsedate_to_datetime(value) if value else None
    except (TypeError, ValueError, IndexError):
        return None
    if parsed is None:
        return None
    return (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).timestamp()


def _first(headers: Any, name: str) -> Optional[str]:
    """A single-valued header (curl_cffi joins repeated ones with commas)."""
    values = headers.get_list(name)
    return values[0] if values else None


def _cache_key(url: str) -> str:
    parts = urlsplit(url.split("#")[0])
    return parts._replace(path=parts.path or "/").geturl()


def _header(headers: Mapping[str, Optional[str]], name: str) -> Optional[str]:
    return next((value for key, value in headers.items() if key.lower() == name), None)


class CacheEntry:
    """A stored response, with what the freshness computation needs (RFC 9111 4.2)."""

    def __init__(self, key: str, url: str, status_code: int, reason: str, headers: Any, http_version: int,
                 vary: Dict[str, Optional[str]], request_time: float, response_time: float,
                 content: Optional[bytes] = None, body_file: Optional[str] = None, body_size: int = 0):
        self.key = key
        self.url = url
        self.status_code = status_code
        self.reason = reason
        self.headers = headers if isinstance(headers, curl_requests.Headers) else \
            curl_requests.Headers([tuple(pair) for pair in headers])
        self.http_version = http_version
        self.vary = vary
        self.request_time = request_time
        self.response_time = response_time
        self._content = content
        self.body_file = body_file
        self.body_size = len(content) if content is not None else body_size
        self.file: Optional[str] = None  # its metadata, in a disk cache

    @classmethod
    def from_response(cls, key: str, response: Any, vary: Dict[str, Optional[str]], request_time: float,
                      response_time: float) -> "CacheEntry":
        headers = [(k, v) for k, v in response.headers.multi_items() if k.lower() != "set-cookie"]
        return cls(key, response.url or key, response.status_code, response.reason, curl_requests.Headers(headers),
                   response.http_version, vary, request_time, response_time, content=response.content or b"")

    @property
    def content(self) -> bytes:
        if self._content is not None:
            return self._content
        with open(self.body_file, "rb") as body:  # type: ignore[arg-type]
            return body.read()

    @property
    def size(self) -> int:
        return self.body_size + 64 * len(self.headers)

    def _directives(self) -> Dict[str, Optional[str]]:
        return _directives(self.headers.get_list("cache-control"))

    def lifetime(self) -> float:
        headers = self.headers
        directives = self._directives()
        max_age = _seconds(directives.get("max-age")) if "max-age" in directives else None
        if max_age is not None:
            return max_age
        date = _http_date(_first(headers, "date")) or self.response_time
        if "expires" in headers:
            expires = _http_date(_first(headers, "expires"))
            return max(0.0, expires - date) if expires is not None else 0.0
        modified = _http_date(_first(headers, "last-modified"))
        if modified is not None and self.status_code in HEURISTIC_STATUSES:
            return max(0.0, (date - modified) / 10)
        return 0.0

    def age(self, now: Optional[float] = None) -> float:
        date = _http_date(_first(self.headers, "date")) or self.response_time
        apparent = max(0.0, self.response_time - date)
        corrected = (_seconds(_first(self.headers, "age")) or 0) + (self.response_time - self.request_time)
        return max(apparent, corrected) + ((now or time.time()) - self.response_time)

    def fresh(self, now: Optional[float] = None) -> bool:
        if "no-cache" in self._directives():
            return False
        return self.lifetime() > self.age(now)

    def stale_while_revalidate(self, now: Optional[float] = None) -> bool:
        """Stale, but within its stale-while-revalidate window (RFC 5861): served while it is
        revalidated in the background."""
        directives = self._directives()
        window = _seconds(directives.get("stale-while-revalidate"))
        if not window or "no-cache" in directives or "must-revalidate" in directives:
            return False
        lifetime, age = self.lifetime(), self.age(now)
        return lifetime <= age < lifetime + window

    def validators(self) -> Dict[str, str]:
        """The headers of a conditional request for this response."""
        found = {"If-None-Match": _first(self.headers, "etag"), "If-Modified-Since": _first(self.headers, "last-modified")}
        return {name: value for name, value in found.items() if value}

    def matches(self, request_headers: Mapping[str, Optional[str]]) -> bool:
        normalize = lambda value: " ".join(value.split()) if value else None  # noqa: E731
        return all(normalize(_header(request_headers, name)) == normalize(value) for name, value in self.vary.items())

    def response(self) -> Any:
        """The stored response, as a curl_cffi Response."""
        response = curl_requests.Response()
        response.url = self.url
        response.status_code = self.status_code
        response.reason = self.reason
        response.ok = 200 <= self.status_code < 400
        response.headers = curl_requests.Headers(self.headers.multi_items())
        response.content = self.content
        response.http_version = self.http_version
        response.from_cache, response.revalidated, response.stale = True, False, False
        return response

    def metadata(self) -> Dict[str, Any]:
        return {"key": self.key, "url": self.url, "status": self.status_code, "reason": self.reason,
                "headers": [list(pair) for pair in self.headers.multi_items()], "http_version": self.http_version,
                "vary": self.vary, "request_time": self.request_time, "response_time": self.response_time,
                "size": self.body_size}


class HttpCache:
    """An HTTP cache as Chrome's (private, RFC 9111), least recently used out.

    directory: keep it on disk (one metadata file and one body file per response), so that it
    lasts from one run to the next, as Chrome's cache in a profile; None keeps it in memory.
    One cache can serve several sessions: Session(context, cache=shared_cache).
    """

    def __init__(self, directory: Union[str, "os.PathLike[str]", None] = None, max_bytes: int = 64 * 1024 * 1024):
        self.max_bytes = max_bytes
        self.directory = os.fspath(directory) if directory is not None else None
        self._entries: "OrderedDict[str, List[CacheEntry]]" = OrderedDict()
        self._lock = threading.RLock()
        if self.directory is not None:
            os.makedirs(self.directory, exist_ok=True)
            self._load()

    def __len__(self) -> int:
        with self._lock:
            return sum(len(variants) for variants in self._entries.values())

    @property
    def size(self) -> int:
        with self._lock:
            return sum(entry.size for variants in self._entries.values() for entry in variants)

    # -- disk --

    def _load(self) -> None:
        found = []
        for name in os.listdir(self.directory):  # type: ignore[arg-type]
            if not name.endswith(".json"):
                continue
            path = os.path.join(self.directory, name)  # type: ignore[arg-type]
            try:
                with open(path, encoding="utf-8") as file:
                    meta = jsonlib.load(file)
                entry = CacheEntry(meta["key"], meta["url"], meta["status"], meta["reason"], meta["headers"],
                                   meta["http_version"], meta["vary"], meta["request_time"], meta["response_time"],
                                   body_file=path[:-5] + ".body", body_size=meta["size"])
            except (OSError, ValueError, KeyError, TypeError):
                continue
            if os.path.exists(entry.body_file):  # type: ignore[arg-type]
                entry.file = path
                found.append(entry)
        for entry in sorted(found, key=lambda e: e.response_time):
            self._entries.setdefault(entry.key, []).insert(0, entry)
            self._entries.move_to_end(entry.key)

    def _write(self, entry: CacheEntry, body: bool = True) -> None:
        if self.directory is None:
            return
        name = hashlib.sha256((entry.key + "\n" + jsonlib.dumps(sorted(entry.vary.items()))).encode()).hexdigest()[:40]
        base = os.path.join(self.directory, name)
        if body:
            content = entry.content
            with open(base + ".body.tmp", "wb") as file:
                file.write(content)
            os.replace(base + ".body.tmp", base + ".body")
            entry._content, entry.body_file = None, base + ".body"
        with open(base + ".json.tmp", "w", encoding="utf-8") as file:
            jsonlib.dump(entry.metadata(), file)
        os.replace(base + ".json.tmp", base + ".json")
        entry.file = base + ".json"

    @staticmethod
    def _delete(entry: CacheEntry) -> None:
        for path in (entry.file, entry.body_file):
            if path:
                with suppress(OSError):
                    os.remove(path)

    def _forget(self, key: str) -> None:
        for entry in self._entries.pop(key, []):
            self._delete(entry)

    # -- cache --

    def clear(self) -> None:
        with self._lock:
            for key in list(self._entries):
                self._forget(key)

    def get(self, url: str, request_headers: Mapping[str, Optional[str]]) -> Optional[CacheEntry]:
        key = _cache_key(url)
        with self._lock:
            for entry in self._entries.get(key, ()):
                if entry.matches(request_headers):
                    self._entries.move_to_end(key)
                    return entry
        return None

    def store(self, url: str, request_headers: Mapping[str, Optional[str]], response: Any,
              request_time: float, response_time: Optional[float] = None) -> Optional[CacheEntry]:
        """Keep a response to a GET if HTTP lets a private cache keep it."""
        headers = response.headers
        response_directives = _directives(headers.get_list("cache-control"))
        if "no-store" in response_directives or "no-store" in _directives([_header(request_headers, "cache-control")]):
            return None
        status = response.status_code
        explicit = "max-age" in response_directives or "expires" in headers
        if not (status in HEURISTIC_STATUSES or (explicit and status in (302, 307))):
            return None
        vary_names = [name.strip().lower() for value in headers.get_list("vary") for name in (value or "").split(",")
                      if name.strip()]
        if "*" in vary_names:
            return None
        key = _cache_key(url)
        entry = CacheEntry.from_response(key, response, {name: _header(request_headers, name) for name in vary_names},
                                         request_time, response_time or time.time())
        if entry.lifetime() <= 0 and not entry.validators():
            return None  # neither fresh nor revalidable: of no use
        if entry.size > self.max_bytes:
            return None
        with self._lock:
            variants = [old for old in self._entries.pop(key, []) if old.vary != entry.vary]  # same files
            self._write(entry)
            self._entries[key] = [entry, *variants]
            while self.size > self.max_bytes and len(self._entries) > 1:
                self._forget(next(iter(self._entries)))
        return entry

    def freshen(self, entry: CacheEntry, not_modified: Any, request_time: float) -> Any:
        """The stored response, with the headers of a 304 (RFC 9111 4.3.4)."""
        with self._lock:
            updated = {name.lower() for name, _ in not_modified.headers.multi_items()} - NOT_UPDATED
            merged = [(k, v) for k, v in entry.headers.multi_items() if k.lower() not in updated]
            merged += [(k, v) for k, v in not_modified.headers.multi_items() if k.lower() in updated]
            entry.headers = curl_requests.Headers(merged)
            entry.request_time, entry.response_time = request_time, time.time()
            if entry.file:
                self._write(entry, body=False)
        response = entry.response()
        response.revalidated = True
        response.http_version = not_modified.http_version
        return response

    @staticmethod
    def serve(entry: CacheEntry) -> Any:
        return entry.response()

    def invalidate(self, url: str, response: Any = None) -> None:
        """Forget url after an unsafe request to it, and the same-origin Location / Content-Location."""
        urls = [url]
        for name in ("location", "content-location"):
            target = response.headers.get(name) if response is not None else None
            if target:
                target = urljoin(url, target)
                if _origin(target) == _origin(url):
                    urls.append(target)
        with self._lock:
            for target in urls:
                self._forget(_cache_key(target))


# --- HTTP/3 --------------------------------------------------------------------------------------

def parse_alt_svc(value: str) -> Optional[List[Tuple[str, str, int, int]]]:
    """An Alt-Svc header as (protocol, host, port, max age) alternatives; None for "clear"."""
    if value.strip().lower() == "clear":
        return None
    alternatives = []
    for item in re.findall(r'(?:[^,"]|"[^"]*")+', value):
        found = re.match(r'\s*([^=\s;]+)\s*=\s*"([^"]*)"(.*)', item)
        if not found:
            continue
        protocol, authority, parameters = found.groups()
        host, _, port = authority.rpartition(":")
        if not port.isdigit():
            continue
        max_age = re.search(r';\s*ma\s*=\s*"?(\d+)', parameters)
        alternatives.append((protocol, host.strip("[]"), int(port), int(max_age.group(1)) if max_age else 86400))
    return alternatives


class AltSvc:
    """The origins that announced HTTP/3, as Chrome remembers them (Alt-Svc, RFC 7838).

    For an origin that announced h3, Chrome sends the next requests on the connection it has
    and opens a QUIC connection in the background; once it is up, the requests go over it. An
    origin whose QUIC connection failed stays on TCP for 5 minutes, then 10, 20... One AltSvc
    can serve several sessions.
    """

    BROKEN = 300.0

    def __init__(self):
        self._h3: Dict[Tuple[str, int], Tuple[float, str, int]] = {}
        self._broken: Dict[Tuple[str, int], Tuple[float, int]] = {}
        self._working: Dict[Tuple[str, int], float] = {}

    @staticmethod
    def _key(url: str) -> Tuple[str, int]:
        parts = urlsplit(url)
        return (parts.hostname or "").lower(), parts.port or 443

    def update(self, url: str, header: Optional[str]) -> None:
        if not header or urlsplit(url).scheme != "https":
            return
        key = self._key(url)
        alternatives = parse_alt_svc(header)
        for protocol, host, port, max_age in alternatives or ():
            if protocol == "h3":
                endpoint = (host.lower() or key[0], port)
                if self._h3.get(key, (0.0, "", 0))[1:] != endpoint:
                    self._working.pop(key, None)
                self._h3[key] = (time.time() + max_age, *endpoint)
                return
        self._h3.pop(key, None)  # a new header replaces the alternatives
        self._working.pop(key, None)

    def state(self, url: str) -> str:
        """"tcp", "probe" (h3 announced, no QUIC connection known to work yet) or "h3"."""
        key, now = self._key(url), time.time()
        if self._h3.get(key, (0.0,))[0] <= now or self._broken.get(key, (0.0, 0))[0] > now:
            return "tcp"
        return "h3" if key in self._working else "probe"

    def h3(self, url: str) -> bool:
        """Whether url's origin announced HTTP/3 and its QUIC connections are not broken."""
        return self.state(url) != "tcp"

    def alternative(self, url: str) -> Optional[Tuple[str, int]]:
        """The host and port of url's HTTP/3 alternative."""
        entry = self._h3.get(self._key(url))
        return (entry[1], entry[2]) if entry else None

    def handshake(self, url: str) -> Optional[float]:
        """How long the QUIC handshake of url's origin took, once it worked."""
        return self._working.get(self._key(url))

    def working(self, url: str, seconds: float) -> None:
        key = self._key(url)
        self._working[key] = seconds
        self._broken.pop(key, None)

    def broken(self, url: str) -> None:
        key = self._key(url)
        self._working.pop(key, None)
        count = self._broken.get(key, (0.0, 0))[1] + 1
        self._broken[key] = (time.time() + self.BROKEN * 2 ** (count - 1), count)

    def worked(self, url: str) -> None:
        self._broken.pop(self._key(url), None)


# --- requests sent by the browser ----------------------------------------------------------------

FETCH_SCRIPT = """async ([url, init, text, bytes]) => {
  if (bytes !== null) init.body = Uint8Array.from(atob(bytes), c => c.charCodeAt(0));
  else if (text !== null) init.body = text;
  const response = await fetch(url, init);
  const body = new Uint8Array(await response.arrayBuffer());
  let binary = '';
  for (let i = 0; i < body.length; i += 0x8000) binary += String.fromCharCode.apply(null, body.subarray(i, i + 0x8000));
  return {url: response.url, status: response.status, reason: response.statusText, headers: [...response.headers],
          body: btoa(binary), redirected: response.redirected};
}"""


class BrowserResponse:
    """The response to a request sent by the browser (Session.request(..., page=page)).

    fetch() runs in the isolated world: the page's scripts do not see it (neither their own
    fetch hooks nor Resource Timing). Its headers are those fetch() shows: without Set-Cookie,
    and for another origin only those CORS exposes.
    """

    def __init__(self, result: Mapping[str, Any]):
        self.url = result["url"]
        self.status_code = result["status"]
        self.reason = result["reason"]
        self.ok = 0 < self.status_code < 400
        self.headers = curl_requests.Headers([tuple(pair) for pair in result["headers"]])
        self.content = base64.b64decode(result["body"])
        self.redirected = result["redirected"]
        self.history: List[Any] = []

    @property
    def encoding(self) -> str:
        found = re.search(r"charset=([\w.-]+)", self.headers.get("content-type") or "")
        return found.group(1) if found else "utf-8"

    @property
    def text(self) -> str:
        return self.content.decode(self.encoding, errors="replace")

    def json(self, **kwargs: Any) -> Any:
        return jsonlib.loads(self.content, **kwargs)

    def raise_for_status(self) -> None:
        if not self.ok:
            raise curl_requests.exceptions.HTTPError(f"HTTP Error {self.status_code}: {self.reason}", 0, self)

    def __repr__(self):
        return f"<BrowserResponse [{self.status_code}]>"


def _fetch_arguments(method: str, url: str, data: Any, json: Any, content: Any, headers: Optional[Mapping[str, str]],
                     referer: Optional[str], cache: str, allow_redirects: bool) -> List[Any]:
    init: Dict[str, Any] = {"method": method, "headers": dict(headers or {}), "credentials": "include",
                            "cache": cache, "redirect": "follow" if allow_redirects else "manual"}
    if referer:
        init["referrer"] = referer
    has_type = any(name.lower() == "content-type" for name in init["headers"])
    text = raw = None
    if json is not None:
        text = jsonlib.dumps(json, separators=(",", ":"))
        if not has_type:
            init["headers"]["Content-Type"] = "application/json"
    elif isinstance(data, (dict, list, tuple)):
        text = urlencode(data, doseq=True)
        if not has_type:
            init["headers"]["Content-Type"] = "application/x-www-form-urlencoded"
    else:
        body = data if data is not None else content
        if isinstance(body, str):
            text = body
        elif body is not None:
            raw = base64.b64encode(bytes(body)).decode("ascii")
    return [url, init, text, raw]


# --- the session -------------------------------------------------------------------------------

def _proxy_url(proxy: Union[str, Mapping[str, str], None]) -> Optional[str]:
    if proxy is None or isinstance(proxy, str):
        return proxy
    server = proxy["server"]
    if "://" not in server:
        server = "http://" + server
    if proxy.get("username"):
        scheme, rest = server.split("://", 1)
        credentials = quote(proxy["username"], safe="") + ":" + quote(proxy.get("password") or "", safe="")
        server = f"{scheme}://{credentials}@{rest}"
    return server


def _with_params(url: str, params: Any) -> str:
    if not params:
        return url
    if isinstance(params, bytes):
        query = params.decode()
    elif isinstance(params, str):
        query = params
    else:
        query = urlencode(params, doseq=True)
    parts = urlsplit(url)
    return parts._replace(query=f"{parts.query}&{query}" if parts.query else query).geturl()


_CALLBACKS: Dict[str, Any] = {}


def _prereq_abort() -> Any:
    """A curl PREREQFUNCTION that stops a transfer once its connection is up, before the request:
    the handshake alone, whose connection stays for the next requests (None without cffi
    callbacks)."""
    if "prereq" not in _CALLBACKS:
        try:
            from curl_cffi._wrapper import ffi
            callback = ffi.callback("int(void *, char *, char *, int, int)", lambda *args: 1)  # CURL_PREREQFUNC_ABORT
            _CALLBACKS["prereq"] = (callback, ffi.cast("void *", callback))
        except Exception:  # pragma: no cover - no executable memory for callbacks
            _CALLBACKS["prereq"] = None
    found = _CALLBACKS["prereq"]
    return found[1] if found else None


def _progress_callback(stop: Any) -> Any:
    """A curl XFERINFOFUNCTION that aborts the transfer once stop() is true."""
    try:
        from curl_cffi._wrapper import ffi
        callback = ffi.callback("int(void *, int64_t, int64_t, int64_t, int64_t)", lambda *args: 1 if stop() else 0)
        return callback, ffi.cast("void *", callback)
    except Exception:  # pragma: no cover
        return None


class _Curl(Curl):
    """A curl handle that also takes the callbacks of the background jobs (curl_cffi only sets
    the function pointers it knows)."""

    def setopt(self, option: Any, value: Any) -> Any:
        if option in (CurlOpt.PREREQFUNCTION, CurlOpt.XFERINFOFUNCTION):
            from curl_cffi._wrapper import lib
            return lib._curl_easy_setopt(self._curl, option, value)
        return super().setopt(option, value)


def _own(curl: Any) -> Any:
    if type(curl) is Curl:
        curl.__class__ = _Curl
    return curl


def _sync_session(**arguments: Any) -> Any:
    session = curl_requests.Session(use_thread_local_curl=False, **arguments)
    _own(session.curl)
    return session


class _AsyncCurlSession(curl_requests.AsyncSession):
    async def pop_curl(self) -> Any:
        return _own(await super().pop_curl())


def _slist(entries: Sequence[str]) -> Any:
    from curl_cffi._wrapper import ffi, lib
    head = ffi.NULL
    for entry in entries:
        head = lib.curl_slist_append(head, entry.encode())
    return head


def _free_slist(head: Any) -> None:
    from curl_cffi._wrapper import lib
    with suppress(Exception):
        lib.curl_slist_free_all(head)


class _Base:
    def __init__(self, identity: Optional[Identity], fingerprint: Any, impersonate: Optional[str], proxy: Any,
                 cache: Union[bool, str, "os.PathLike[str]", HttpCache, None], http3: bool, alt_svc: Optional[AltSvc]):
        if identity is None and fingerprint is not None:
            identity = Identity.from_fingerprint(fingerprint)
        self.identity = identity
        self._impersonate = impersonate
        if cache is True:
            cache = HttpCache()
        elif isinstance(cache, (str, os.PathLike)):
            cache = HttpCache(cache)
        self.cache = cache if isinstance(cache, HttpCache) else None
        self.alt_svc = alt_svc if alt_svc is not None else AltSvc()
        self.http3 = bool(http3) and proxy is None  # Chrome leaves QUIC off behind a proxy
        self._closing = False
        self._slists: Dict[Any, Any] = {}

    @property
    def impersonate(self) -> str:
        return self._impersonate or impersonate_target(self.identity.user_agent)

    def _curl_arguments(self, proxy: Any, options: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """curl_cffi Session arguments: for TCP, and for QUIC (its own connections, so that the
        TCP ones stay for the requests that go back to TCP, as in Chrome)."""
        self._timeout = options.get("timeout", 30)
        tcp = {"impersonate": self.impersonate, "proxy": _proxy_url(proxy), "default_headers": False,
               "discard_cookies": True, "allow_redirects": False, **options}
        self._quic_curl_base = {**QUIC_OPTIONS, **(options.get("curl_options") or {})}
        return tcp, {**tcp, "curl_options": dict(self._quic_curl_base)}

    def _connect_to(self, entries: Sequence[str]) -> Any:
        """A CONNECT_TO list for curl (kept until the session closes)."""
        key = tuple(entries)
        if key not in self._slists:
            self._slists[key] = _slist(entries)
        return self._slists[key]

    def _connect_entry(self, url: str) -> Optional[str]:
        """The CONNECT_TO entry that sends url's QUIC connections to its Alt-Svc endpoint."""
        alternative = self.alt_svc.alternative(url)
        host, port = AltSvc._key(url)
        if alternative is None or alternative == (host, port):
            return None
        alt_host, alt_port = alternative
        return f"{host}:{port}:{'' if alt_host == host else alt_host}:{alt_port}"

    def _quic_curl_options(self, entries: Sequence[str], probe: bool = False, progress: Any = None) -> Dict[str, Any]:
        options = dict(self._quic_curl_base)
        if entries:
            options[CurlOpt.CONNECT_TO] = self._connect_to(entries)
        if probe:
            options[CurlOpt.PREREQFUNCTION] = _prereq_abort()
        if progress is not None:
            options.update({CurlOpt.NOPROGRESS: 0, CurlOpt.XFERINFOFUNCTION: progress})
        return options

    def _quic_timeout(self, url: str, options: Mapping[str, Any]) -> Tuple[float, float]:
        """The request's timeout, with the time a QUIC handshake gets before TCP takes over."""
        seconds = self.alt_svc.handshake(url)
        low, high = QUIC_FALLBACK
        connect = high if seconds is None else max(low, min(high, 4 * seconds + 0.1))
        total = options.get("timeout", self._timeout)
        if isinstance(total, tuple):
            total = sum(total)
        if not total:
            return connect, 365 * 86400.0
        connect = min(connect, total)
        return connect, max(0.001, total - connect)

    def _free_slists(self) -> None:
        for head in self._slists.values():
            _free_slist(head)
        self._slists.clear()

    @staticmethod
    def _quic_failed(error: Exception, method: str) -> bool:
        """Whether a request over QUIC failed before the server could act on it."""
        code = int(getattr(error, "code", 0) or 0)
        if code in (7, 35, 96):  # could not connect, TLS handshake, QUIC connect error
            return True
        if code == 28:
            return "Connection timed out" in str(error)
        if code == 56:  # the port refused the datagrams (ICMP): no QUIC server there
            return "QUIC" in str(error) and ("10054" in str(error) or "refused" in str(error).lower())
        return code == 95 and method in SAFE_METHODS  # HTTP/3 layer error

    def _headers(self, method: str, url: str, mode: str, referer: Optional[str], content_type: Optional[str],
                 extra: Optional[Mapping[str, str]], cookies: Optional[str], redirected_site: Optional[str],
                 cache: str = "default", conditional: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
        identity, navigate = self.identity, mode == "navigate"
        values: Dict[str, Optional[str]] = {
            "sec-ch-ua": identity.sec_ch_ua or None,
            "sec-ch-ua-mobile": identity.sec_ch_ua_mobile if identity.sec_ch_ua else None,
            "sec-ch-ua-platform": identity.sec_ch_ua_platform or None,
            "User-Agent": identity.user_agent,
            "Accept": identity.accept if navigate else "*/*",
            "Sec-Fetch-Site": redirected_site or fetch_site(url, referer),
            "Sec-Fetch-Mode": "navigate" if navigate else "cors",
            "Sec-Fetch-Dest": "document" if navigate else "empty",
            "Referer": referer_header(url, referer),
            "Accept-Encoding": "gzip, deflate, br, zstd",
            "Accept-Language": identity.accept_language,
            "Cookie": cookies,
            "Priority": "u=0, i" if navigate else "u=1, i",
            "Content-Type": None if content_type == SUPPRESS else content_type,
        }
        if navigate:
            values["Upgrade-Insecure-Requests"] = "1"
            values["Sec-Fetch-User"] = "?1"
            if method not in ("GET", "HEAD"):
                values["Cache-Control"] = "max-age=0"
        # The headers Chrome adds for fetch()'s cache modes (and a reload: mode "no-cache").
        if cache in ("reload", "no-store"):
            values["Pragma"] = values["Cache-Control"] = "no-cache"
        elif cache == "no-cache":
            values["Cache-Control"] = "max-age=0"
        values.update(conditional or {})
        if referer and (method not in ("GET", "HEAD") or (not navigate and _origin(url) != _origin(referer))):
            values["Origin"] = _origin(referer)
        known = {name.lower(): name for name in values}
        added: Dict[str, str] = {}
        for name, value in (extra or {}).items():
            if name.lower() in known:
                values[known[name.lower()]] = value
            else:
                added[name] = value
        headers: Dict[str, str] = {}
        for name in NAVIGATE_ORDER if navigate else FETCH_ORDER:
            if name == "extra":
                headers.update({k: v for k, v in added.items() if v is not None})
            elif values.get(name) is not None:
                headers[name] = values[name]  # type: ignore[assignment]
        if content_type == SUPPRESS:
            headers["Content-Type"] = None  # type: ignore[assignment]  # "Content-Type:" takes curl's away
        return headers

    @staticmethod
    def _content_type(data: Any, json: Any, content: Any, headers: Optional[Mapping[str, str]]) -> Optional[str]:
        """The Content-Type Chrome gives a body: SUPPRESS for bytes (curl would add its own)."""
        if headers and any(name.lower() == "content-type" for name in headers):
            return None
        if json is not None:
            return "application/json"
        if isinstance(data, (dict, list, tuple)):
            return "application/x-www-form-urlencoded"
        body = data if data is not None else content
        if isinstance(body, str):
            return "text/plain;charset=UTF-8"
        if body is not None:
            return SUPPRESS
        return None

    @staticmethod
    def _policy(cache: str, headers: Optional[Mapping[str, str]]) -> str:
        """How the cache serves a request: its cache mode, or what the caller's headers ask."""
        if cache not in CACHE_MODES:
            raise ValueError(f"cache must be one of {', '.join(CACHE_MODES)}")
        if cache != "default" or not headers:
            return cache
        names = {name.lower() for name in headers}
        if names & {"if-none-match", "if-modified-since", "if-match", "if-unmodified-since", "if-range", "range"}:
            return "no-store"  # the caller validates: the cache stays out (Fetch, Chrome)
        directives = _directives([v for k, v in headers.items() if k.lower() in ("cache-control", "pragma")])
        if "no-store" in directives:
            return "no-store"
        if "no-cache" in directives:
            return "reload"
        if directives.get("max-age") == "0":
            return "no-cache"
        return cache

    def _lookup(self, method: str, url: str, headers: Mapping[str, Optional[str]], policy: str,
                options: Mapping[str, Any]) -> Tuple[Optional[CacheEntry], Optional[Dict[str, str]], bool]:
        """The cached response for a request, the validators when it must be revalidated, and
        whether it is served now and revalidated in the background (stale-while-revalidate)."""
        if (self.cache is None or method != "GET" or policy in ("reload", "no-store")
                or options.get("stream") or options.get("content_callback")):
            return None, None, False
        entry = self.cache.get(url, headers)
        if entry is None:
            return None, None, False
        if policy == "force-cache" or (policy == "default" and entry.fresh()):
            return entry, None, False
        if policy == "default" and entry.stale_while_revalidate():
            return entry, entry.validators(), True
        validators = entry.validators()
        return (entry, validators, False) if validators else (None, None, False)

    def _route(self, url: str, options: Mapping[str, Any]) -> str:
        """"h3", "tcp", or "probe" (TCP now, and a QUIC handshake in the background)."""
        if not self.http3 or "http_version" in options or urlsplit(url).scheme != "https":
            return "tcp"
        state = self.alt_svc.state(url)
        if state == "probe" and _prereq_abort() is None:
            return "h3"  # no background handshake possible: QUIC right away, TCP if it fails
        return state

    def _send_options(self, url: str, headers: Dict[str, Optional[str]], options: Dict[str, Any],
                      route: str = "tcp") -> Dict[str, Any]:
        """curl's options for a request.

        curl-impersonate sorts the headers in its own order: give it Chrome's (with the
        Content-Length curl adds, first as in Chrome). Chrome says Connection: keep-alive over
        HTTP/1.1 (curl leaves it out of HTTP/2 and HTTP/3, and Priority out of HTTP/1.1). Over
        plain http Chrome speaks HTTP/1.1 (curl would offer an h2c upgrade).
        """
        options = dict(options)
        if urlsplit(url).scheme == "http":
            options.setdefault("http_version", "v1")
            headers.pop("Priority", None)
        elif route == "h3":
            options["http_version"] = "v3only"
            options["timeout"] = self._quic_timeout(url, options)
        headers = {"Connection": "keep-alive", **headers}
        order = ",".join(["host", "connection", "content-length",
                          *(name.lower() for name, value in headers.items() if value is not None and name != "Connection")])
        extra = options.pop("extra_fp", None) or {}
        if not isinstance(extra, dict):
            extra = dict(vars(extra))
        return {**options, "headers": headers, "extra_fp": {**extra, "header_order": order}}

    def _finish(self, method: str, url: str, headers: Mapping[str, Optional[str]], response: Any,
                entry: Optional[CacheEntry], request_time: float, h3: bool, policy: str, options: Mapping[str, Any]) -> Any:
        """Alt-Svc and the cache after a response from the network."""
        response.from_cache = response.revalidated = response.stale = False
        if h3 and response.http_version == HTTP3:
            self.alt_svc.worked(url)
        self.alt_svc.update(url, response.headers.get("alt-svc"))
        if self.cache is None:
            return response
        if entry is not None and response.status_code == 304:
            return self.cache.freshen(entry, response, request_time)
        if method == "GET":
            if policy != "no-store" and not options.get("stream") and not options.get("content_callback"):
                self.cache.store(url, headers, response, request_time)
        elif method not in SAFE_METHODS and response.status_code < 400:
            self.cache.invalidate(url, response)
        return response

    def _redirect_site(self, site: Optional[str], url: str, referer: Optional[str], response: Any) -> str:
        # A redirect keeps the most cross-site value of the chain.
        if not referer:
            return site or "none"
        hop_site = fetch_site(urljoin(response.url or url, response.headers["location"]), response.url or url)
        return max(site or fetch_site(url, referer), hop_site, key=["none", "same-origin", "same-site", "cross-site"].index)

    @staticmethod
    def _next(method: str, url: str, response: Any, data: Any, json: Any, content: Any):
        url = urljoin(response.url or url, response.headers["location"])
        if response.status_code == 303 or (response.status_code in (301, 302) and method == "POST"):
            return ("GET" if method != "HEAD" else "HEAD"), url, None, None, None
        return method, url, data, json, content


SESSION_DOC = """
    context: a browser context whose cookies and headers the requests share. Its headers are
    read once, from a page opened and closed on an address that never leaves the browser.
    fingerprint: a stealthwright.fingerprint fingerprint, whose headers win over the context's.
    Without context the cookies stay in the session (session.cookies).
    proxy: "http://user:pass@host:port", "socks5://host:port", or a launch() proxy dict.
    cache: True (an HTTP cache in memory), a directory (an HTTP cache on disk, kept from one run
    to the next), an HttpCache shared by sessions, or False.
    http3: HTTP/3 for the origins that announce it (off behind a proxy, as in Chrome).
    alt_svc: an AltSvc shared by sessions.
    Other keyword arguments go to curl_cffi's Session (timeout, verify...).
"""

CacheArgument = Union[bool, str, "os.PathLike[str]", HttpCache, None]


class Session(_Base):
    __doc__ = "Requests with the browser's TLS fingerprint, headers, cookies and HTTP cache.\n" + SESSION_DOC

    def __init__(self, context: Any = None, *, fingerprint: Any = None, identity: Optional[Identity] = None,
                 proxy: Union[str, Mapping[str, str], None] = None, impersonate: Optional[str] = None,
                 cache: CacheArgument = True, http3: bool = True, alt_svc: Optional[AltSvc] = None, **options: Any):
        if identity is None and fingerprint is None:
            if context is None:
                raise ValueError("Session needs a browser context, a fingerprint or an identity")
            identity = self._probe_context(context)
        super().__init__(identity, fingerprint, impersonate, proxy, cache, http3, alt_svc)
        self.context = context
        self.cookies = CookieJar()
        tcp, self._quic_arguments = self._curl_arguments(proxy, options)
        # One handle, used under a lock: the background revalidations go on its connections.
        self.curl = _sync_session(**tcp)
        self._curl_lock = threading.Lock()
        # QUIC connections, by origin: each on its own handle, where its background handshake left it.
        self.quic: Dict[Tuple[str, int], Any] = {}
        self._quic_locks: Dict[Tuple[str, int], threading.Lock] = {}
        self._guard = threading.Lock()
        self._threads: Dict[Any, threading.Thread] = {}
        self._pending: List[Tuple[str, Any]] = []  # Set-Cookie of background responses, for this thread
        self._progress = _progress_callback(lambda: self._closing)

    @staticmethod
    def _probe_context(context: Any) -> Identity:
        seen: Dict[str, Any] = {}
        page = context.new_page()
        try:
            page.route(PROBE_URL, _probe_handler(seen))
            page.goto(PROBE_URL)
            languages = page.evaluate("navigator.languages")
        finally:
            page.close()
        return _identity_from_probe(seen, languages)

    def _cookies_for(self, url: str) -> Optional[str]:
        if self.context is not None:
            return cookie_header([c for c in self.context.cookies(url) if _matches(c, url)])
        return cookie_header(self.cookies.for_url(url))

    def _store(self, url: str, response: Any) -> None:
        cookies = [c for c in (parse_set_cookie(h, url) for h in response.headers.get_list("set-cookie")) if c]
        if not cookies:
            return
        if self.context is None:
            self.cookies.add(cookies)
            return
        add, remove = _to_context_cookies(cookies)
        if add:
            self.context.add_cookies(add)
        for cookie in remove:
            self.context.clear_cookies(name=cookie["name"], domain=cookie["domain"], path=cookie["path"])

    def _apply_pending(self) -> None:
        while self._pending:
            url, response = self._pending.pop(0)
            self._store(url, response)

    # -- background work --

    def _background(self, name: Any, target: Any, *args: Any) -> None:
        with self._guard:
            if self._closing or name in self._threads:
                return
            thread = threading.Thread(target=self._run, args=(name, target, args), daemon=True, name="stealthwright-http")
            self._threads[name] = thread
        thread.start()

    def _run(self, name: Any, target: Any, args: Tuple[Any, ...]) -> None:
        try:
            target(*args)
        except Exception:
            pass  # as Chrome: a failed background job changes nothing
        finally:
            with self._guard:
                self._threads.pop(name, None)

    def _quic_session(self, key: Tuple[str, int]) -> Tuple[Any, threading.Lock]:
        with self._guard:
            if key not in self.quic:
                self.quic[key] = _sync_session(**self._quic_arguments)
                self._quic_locks[key] = threading.Lock()
            return self.quic[key], self._quic_locks[key]

    def _entries(self, url: str) -> List[str]:
        entry = self._connect_entry(url)
        return [entry] if entry else []

    def _probe(self, url: str) -> None:
        """Chrome's background QUIC job: the handshake alone, whose connection the next requests use."""
        session, lock = self._quic_session(AltSvc._key(url))
        started, ok = time.monotonic(), False
        with lock:
            progress = self._progress[1] if self._progress else None
            session.curl_options = self._quic_curl_options(self._entries(url), probe=True, progress=progress)
            try:
                session.request("GET", url, http_version="v3only", timeout=(QUIC_PROBE_TIMEOUT, 1.0))
                ok = True
            except curl_requests.exceptions.RequestException as error:
                ok = int(getattr(error, "code", 0) or 0) == 42  # stopped once connected, before the request
            finally:
                session.curl_options = self._quic_curl_options(self._entries(url))
                if self._closing:  # close() left this handle to the handshake
                    session.close()
        if self._closing:
            return
        if ok:
            self.alt_svc.working(url, time.monotonic() - started)
        else:
            self.alt_svc.broken(url)

    def _revalidate(self, url: str, headers: Dict[str, Optional[str]], entry: CacheEntry, options: Dict[str, Any]) -> None:
        if self._closing:
            return
        request_time = time.time()
        response, h3 = self._send("GET", url, dict(headers), options, abortable=True)
        self._pending.append((url, response))
        self._finish("GET", url, headers, response, entry, request_time, h3, "default", options)

    # -- requests --

    def _perform(self, session: Any, lock: threading.Lock, curl_options: Optional[Dict[str, Any]], abortable: bool,
                 method: str, url: str, send: Dict[str, Any], body: Dict[str, Any]) -> Any:
        with lock:
            saved = session.curl_options
            if curl_options is not None:
                session.curl_options = curl_options
            if abortable and self._progress:  # a background request stops when the session closes
                session.curl_options = {**session.curl_options, CurlOpt.NOPROGRESS: 0,
                                        CurlOpt.XFERINFOFUNCTION: self._progress[1]}
            try:
                return session.request(method, url, **body, **send)
            finally:
                if abortable:
                    session.curl_options = saved

    def _send(self, method: str, url: str, headers: Dict[str, Optional[str]], options: Dict[str, Any],
              abortable: bool = False, **body: Any):
        route = self._route(url, options)
        if route == "probe":
            self._background(("probe", AltSvc._key(url)), self._probe, url)
        if route == "h3":
            session, lock = self._quic_session(AltSvc._key(url))
            send = self._send_options(url, headers, options, "h3")
            try:
                return self._perform(session, lock, self._quic_curl_options(self._entries(url)), abortable,
                                     method, url, send, body), True
            except curl_requests.exceptions.RequestException as error:
                if not self._quic_failed(error, method):
                    raise
            self.alt_svc.broken(url)  # as Chrome: back to TCP, on the connection already open
        send = self._send_options(url, headers, options)
        return self._perform(self.curl, self._curl_lock, None, abortable, method, url, send, body), False

    def request(self, method: str, url: str, *, params: Any = None, data: Any = None, json: Any = None, content: Any = None,
                headers: Optional[Mapping[str, str]] = None, mode: Optional[str] = None, referer: Optional[str] = None,
                cache: str = "default", page: Any = None, allow_redirects: bool = True, max_redirects: int = 20,
                **options: Any):
        """A request; mode is "navigate" (as a typed URL, a link or a form) or "fetch" (as fetch()).

        By default GET navigates and the other methods fetch. referer is the page the request
        comes from (Sec-Fetch-Site, Referer and Origin follow it); None for a typed URL.
        cache is a fetch() cache mode: default, no-store, reload, no-cache (a reload), force-cache.
        page: send it from this page with the browser's own fetch() (its cache, connections and
        cookies; the page's origin and CORS apply); the response is a BrowserResponse.
        """
        self._apply_pending()
        method = method.upper()
        url = _with_params(url, params)
        if page is not None:
            if mode == "navigate":
                raise ValueError("page= sends fetch() requests: mode='navigate' is not possible")
            self._policy(cache, headers)
            return BrowserResponse(page.evaluate(FETCH_SCRIPT, _fetch_arguments(
                method, url, data, json, content, headers, referer, cache, allow_redirects)))
        mode = mode or ("navigate" if method == "GET" else "fetch")
        content_type = self._content_type(data, json, content, headers)
        policy = self._policy(cache, headers)
        history = []
        site = None
        for _ in range(max_redirects + 1):
            cookies = self._cookies_for(url)
            request_headers = self._headers(method, url, mode, referer, content_type, headers, cookies, site, cache)
            entry, conditional, background = self._lookup(method, url, request_headers, policy, options)
            if entry is not None and (conditional is None or background):
                response = self.cache.serve(entry)  # type: ignore[union-attr]
                if background:  # stale-while-revalidate: served now, revalidated behind
                    response.stale = True
                    revalidation = self._headers(method, url, mode, referer, content_type, headers, cookies, site,
                                                 cache, conditional)
                    self._background(("revalidate", entry.key), self._revalidate, url, revalidation, entry, options)
            else:
                if conditional:
                    request_headers = self._headers(method, url, mode, referer, content_type, headers, cookies, site,
                                                    cache, conditional)
                request_time = time.time()
                response, h3 = self._send(method, url, request_headers, options, data=data, json=json, content=content)
                self._store(url, response)
                response = self._finish(method, url, request_headers, response, entry, request_time, h3, policy, options)
            if not allow_redirects or response.status_code not in REDIRECTS or "location" not in response.headers:
                break
            history.append(response)
            site = self._redirect_site(site, url, referer, response)
            method, url, data, json, content = self._next(method, url, response, data, json, content)
        else:
            raise curl_requests.exceptions.TooManyRedirects(f"More than {max_redirects} redirects")
        response.history = history
        return response

    def get(self, url: str, **kwargs: Any):
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any):
        return self.request("POST", url, **kwargs)

    def put(self, url: str, **kwargs: Any):
        return self.request("PUT", url, **kwargs)

    def patch(self, url: str, **kwargs: Any):
        return self.request("PATCH", url, **kwargs)

    def delete(self, url: str, **kwargs: Any):
        return self.request("DELETE", url, **kwargs)

    def head(self, url: str, **kwargs: Any):
        return self.request("HEAD", url, **kwargs)

    def options(self, url: str, **kwargs: Any):
        return self.request("OPTIONS", url, **kwargs)

    def wait(self, handshakes: bool = True) -> None:
        """Wait for the background work to end: revalidations, and QUIC handshakes (up to 10 s
        for a server that does not answer)."""
        while True:
            with self._guard:
                threads = [t for name, t in self._threads.items() if handshakes or name[0] != "probe"]
            if not threads:
                break
            for thread in threads:
                thread.join()
        self._apply_pending()

    def close(self) -> None:
        with self._guard:
            self._closing = True
        self.wait(handshakes=False)  # a background handshake closes its own handle when it ends
        with self._curl_lock:
            self.curl.close()
        handshakes = False
        for key, session in list(self.quic.items()):
            lock = self._quic_locks[key]
            if lock.acquire(blocking=False):
                try:
                    session.close()
                finally:
                    lock.release()
            else:
                handshakes = True
        if not handshakes:
            self._free_slists()

    def __enter__(self):
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


class AsyncSession(_Base):
    __doc__ = "Session for the async API: AsyncSession.create(context, ...) (the probe is awaited).\n" + SESSION_DOC

    def __init__(self, context: Any = None, *, fingerprint: Any = None, identity: Optional[Identity] = None,
                 proxy: Union[str, Mapping[str, str], None] = None, impersonate: Optional[str] = None,
                 cache: CacheArgument = True, http3: bool = True, alt_svc: Optional[AltSvc] = None, **options: Any):
        if identity is None and fingerprint is None:
            raise ValueError("Use await AsyncSession.create(context) to read the headers of a context")
        super().__init__(identity, fingerprint, impersonate, proxy, cache, http3, alt_svc)
        self.context = context
        self.cookies = CookieJar()
        tcp, self._quic_arguments = self._curl_arguments(proxy, options)
        self.curl = _AsyncCurlSession(**tcp)
        self.quic: Optional[Any] = None  # QUIC connections, created for the first origin over HTTP/3
        self._quic_probe: Optional[Any] = None  # background handshakes, on the same connection pool
        self._quic_entries: Dict[Tuple[str, int], str] = {}
        self._tasks: Dict[Any, Any] = {}
        self._progress = _progress_callback(lambda: self._closing)

    @classmethod
    async def create(cls, context: Any = None, *, fingerprint: Any = None, **kwargs: Any) -> "AsyncSession":
        identity = kwargs.pop("identity", None)
        if identity is None and fingerprint is None:
            seen: Dict[str, Any] = {}
            page = await context.new_page()
            try:
                async def handle(route):
                    seen.update(route.request.headers)
                    await route.fulfill(status=200, content_type="text/html", body="<!DOCTYPE html><title></title>")
                await page.route(PROBE_URL, handle)
                await page.goto(PROBE_URL)
                languages = await page.evaluate("navigator.languages")
            finally:
                await page.close()
            identity = _identity_from_probe(seen, languages)
        return cls(context, fingerprint=fingerprint, identity=identity, **kwargs)

    async def _cookies_for(self, url: str) -> Optional[str]:
        if self.context is not None:
            return cookie_header([c for c in await self.context.cookies(url) if _matches(c, url)])
        return cookie_header(self.cookies.for_url(url))

    async def _store(self, url: str, response: Any) -> None:
        cookies = [c for c in (parse_set_cookie(h, url) for h in response.headers.get_list("set-cookie")) if c]
        if not cookies:
            return
        if self.context is None:
            self.cookies.add(cookies)
            return
        add, remove = _to_context_cookies(cookies)
        if add:
            await self.context.add_cookies(add)
        for cookie in remove:
            await self.context.clear_cookies(name=cookie["name"], domain=cookie["domain"], path=cookie["path"])

    # -- background work --

    def _background(self, name: Any, target: Any, *args: Any) -> None:
        if self._closing or name in self._tasks:
            return
        self._tasks[name] = asyncio.ensure_future(self._run(name, target, args))

    async def _run(self, name: Any, target: Any, args: Tuple[Any, ...]) -> None:
        try:
            await target(*args)
        except Exception:
            pass
        finally:
            self._tasks.pop(name, None)

    def _quic_session(self) -> Any:
        if self.quic is None:
            self.quic = _AsyncCurlSession(**self._quic_arguments)
        return self.quic

    def _entries(self, url: str) -> List[str]:
        """The CONNECT_TO entries of every origin: one handle pool serves them all."""
        key, entry = AltSvc._key(url), self._connect_entry(url)
        if entry:
            self._quic_entries[key] = entry
        else:
            self._quic_entries.pop(key, None)
        return sorted(self._quic_entries.values())

    async def _probe(self, url: str) -> None:
        quic = self._quic_session()
        if self._quic_probe is None:
            self._quic_probe = _AsyncCurlSession(async_curl=quic.acurl, **self._quic_arguments)
        progress = self._progress[1] if self._progress else None
        self._quic_probe.curl_options = self._quic_curl_options(self._entries(url), probe=True, progress=progress)
        started, ok = time.monotonic(), False
        try:
            await self._quic_probe.request("GET", url, http_version="v3only", timeout=(QUIC_PROBE_TIMEOUT, 1.0))
            ok = True
        except curl_requests.exceptions.RequestException as error:
            ok = int(getattr(error, "code", 0) or 0) == 42
        if self._closing:
            return
        if ok:
            self.alt_svc.working(url, time.monotonic() - started)
        else:
            self.alt_svc.broken(url)

    async def _revalidate(self, url: str, headers: Dict[str, Optional[str]], entry: CacheEntry,
                          options: Dict[str, Any]) -> None:
        request_time = time.time()
        response, h3 = await self._send("GET", url, dict(headers), options)
        await self._store(url, response)
        self._finish("GET", url, headers, response, entry, request_time, h3, "default", options)

    # -- requests --

    async def _send(self, method: str, url: str, headers: Dict[str, Optional[str]], options: Dict[str, Any], **body: Any):
        route = self._route(url, options)
        if route == "probe":
            self._background(("probe", AltSvc._key(url)), self._probe, url)
        if route == "h3":
            quic = self._quic_session()
            quic.curl_options = self._quic_curl_options(self._entries(url))
            send = self._send_options(url, headers, options, "h3")
            try:
                return await quic.request(method, url, **body, **send), True
            except curl_requests.exceptions.RequestException as error:
                if not self._quic_failed(error, method):
                    raise
            self.alt_svc.broken(url)
        send = self._send_options(url, headers, options)
        return await self.curl.request(method, url, **body, **send), False

    async def request(self, method: str, url: str, *, params: Any = None, data: Any = None, json: Any = None,
                      content: Any = None, headers: Optional[Mapping[str, str]] = None, mode: Optional[str] = None,
                      referer: Optional[str] = None, cache: str = "default", page: Any = None,
                      allow_redirects: bool = True, max_redirects: int = 20, **options: Any):
        method = method.upper()
        url = _with_params(url, params)
        if page is not None:
            if mode == "navigate":
                raise ValueError("page= sends fetch() requests: mode='navigate' is not possible")
            self._policy(cache, headers)
            return BrowserResponse(await page.evaluate(FETCH_SCRIPT, _fetch_arguments(
                method, url, data, json, content, headers, referer, cache, allow_redirects)))
        mode = mode or ("navigate" if method == "GET" else "fetch")
        content_type = self._content_type(data, json, content, headers)
        policy = self._policy(cache, headers)
        history = []
        site = None
        for _ in range(max_redirects + 1):
            cookies = await self._cookies_for(url)
            request_headers = self._headers(method, url, mode, referer, content_type, headers, cookies, site, cache)
            entry, conditional, background = self._lookup(method, url, request_headers, policy, options)
            if entry is not None and (conditional is None or background):
                response = self.cache.serve(entry)  # type: ignore[union-attr]
                if background:
                    response.stale = True
                    revalidation = self._headers(method, url, mode, referer, content_type, headers, cookies, site,
                                                 cache, conditional)
                    self._background(("revalidate", entry.key), self._revalidate, url, revalidation, entry, options)
            else:
                if conditional:
                    request_headers = self._headers(method, url, mode, referer, content_type, headers, cookies, site,
                                                    cache, conditional)
                request_time = time.time()
                response, h3 = await self._send(method, url, request_headers, options, data=data, json=json, content=content)
                await self._store(url, response)
                response = self._finish(method, url, request_headers, response, entry, request_time, h3, policy, options)
            if not allow_redirects or response.status_code not in REDIRECTS or "location" not in response.headers:
                break
            history.append(response)
            site = self._redirect_site(site, url, referer, response)
            method, url, data, json, content = self._next(method, url, response, data, json, content)
        else:
            raise curl_requests.exceptions.TooManyRedirects(f"More than {max_redirects} redirects")
        response.history = history
        return response

    async def get(self, url: str, **kwargs: Any):
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs: Any):
        return await self.request("POST", url, **kwargs)

    async def put(self, url: str, **kwargs: Any):
        return await self.request("PUT", url, **kwargs)

    async def patch(self, url: str, **kwargs: Any):
        return await self.request("PATCH", url, **kwargs)

    async def delete(self, url: str, **kwargs: Any):
        return await self.request("DELETE", url, **kwargs)

    async def head(self, url: str, **kwargs: Any):
        return await self.request("HEAD", url, **kwargs)

    async def options(self, url: str, **kwargs: Any):
        return await self.request("OPTIONS", url, **kwargs)

    async def wait(self) -> None:
        """Wait for the background work (QUIC handshakes, revalidations) to end."""
        while self._tasks:
            await asyncio.gather(*list(self._tasks.values()), return_exceptions=True)

    async def close(self) -> None:
        self._closing = True
        for task in list(self._tasks.values()):
            task.cancel()
        await self.wait()
        if self._quic_probe is not None:
            await self._quic_probe.close()
        if self.quic is not None:
            await self.quic.close()
        await self.curl.close()
        self._free_slists()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close()
