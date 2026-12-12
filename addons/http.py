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
- redirects followed as Chrome does (method, cookies at each hop).

    from stealthwright.http import Session

    page.goto("https://site.example/")              # the browser gets past the challenge
    with Session(context, proxy=proxy) as http:     # the same proxy as the browser, if any
        data = http.get("https://site.example/api/items", mode="fetch",
                        referer="https://site.example/").json()

Needs the http extra: pip install stealthwright[http]
"""

from __future__ import annotations

import re
import time
import warnings
from email.utils import parsedate_to_datetime
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union
from urllib.parse import quote, urljoin, urlsplit

try:
    from curl_cffi import requests as curl_requests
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

__all__ = ["AsyncSession", "Identity", "Session", "impersonate_target"]

REDIRECTS = (301, 302, 303, 307, 308)
SUPPRESS = "\0suppress"
PROBE_URL = "https://stealthwright.invalid/"
NAVIGATION_ACCEPT = ("text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,"
                     "application/signed-exchange;v=b3;q=0.7")

# Chrome's header order, measured on its HTTP/2 frames (Chrome 158). "extra" is where the
# headers of the caller go, as Chrome puts those of a page.
NAVIGATE_ORDER = ("Cache-Control", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "Upgrade-Insecure-Requests",
                  "Content-Type", "extra", "User-Agent", "Origin", "Accept", "Sec-Fetch-Site", "Sec-Fetch-Mode",
                  "Sec-Fetch-User", "Sec-Fetch-Dest", "Referer", "Accept-Encoding", "Accept-Language", "Cookie",
                  "Priority")
FETCH_ORDER = ("sec-ch-ua-platform", "User-Agent", "sec-ch-ua", "Content-Type", "extra", "sec-ch-ua-mobile", "Accept",
               "Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest", "Referer", "Accept-Encoding",
               "Accept-Language", "Cookie", "Priority")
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


class _Base:
    def __init__(self, identity: Optional[Identity], fingerprint: Any, impersonate: Optional[str]):
        if identity is None and fingerprint is not None:
            identity = Identity.from_fingerprint(fingerprint)
        self.identity = identity
        self._impersonate = impersonate

    @property
    def impersonate(self) -> str:
        return self._impersonate or impersonate_target(self.identity.user_agent)

    def _headers(self, method: str, url: str, mode: str, referer: Optional[str], content_type: Optional[str],
                 extra: Optional[Mapping[str, str]], cookies: Optional[str], redirected_site: Optional[str]) -> Dict[str, str]:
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
    def _order(url: str, headers: Dict[str, Optional[str]], options: Dict[str, Any]) -> Dict[str, Any]:
        """curl-impersonate sorts the headers in its own order: give it Chrome's (with the
        Content-Length curl adds, first as in Chrome).

        Over plain http Chrome speaks HTTP/1.1 (curl would offer an h2c upgrade), says
        Connection: keep-alive after Host, and sends no Priority.
        """
        options = dict(options)
        if urlsplit(url).scheme == "http":
            options.setdefault("http_version", "v1")
            headers.pop("Priority", None)
            headers = {"Connection": "keep-alive", **headers}
        order = ",".join(["host", "connection", "content-length",
                          *(name.lower() for name, value in headers.items() if value is not None and name != "Connection")])
        extra = options.pop("extra_fp", None) or {}
        if not isinstance(extra, dict):
            extra = dict(vars(extra))
        return {**options, "headers": headers, "extra_fp": {**extra, "header_order": order}}

    @staticmethod
    def _next(method: str, response: Any, data: Any, json: Any, content: Any):
        url = urljoin(response.url, response.headers["location"])
        if response.status_code == 303 or (response.status_code in (301, 302) and method == "POST"):
            return ("GET" if method != "HEAD" else "HEAD"), url, None, None, None
        return method, url, data, json, content


class Session(_Base):
    """Requests with the browser's TLS fingerprint, headers and cookies.

    context: a browser context (sync API) whose cookies and headers the requests share. Its
    headers are read once, from a page opened and closed on an address that never leaves the
    browser. fingerprint: a stealthwright.fingerprint fingerprint, whose headers win over the
    context's. Without context the cookies stay in the session (session.cookies).
    proxy: "http://user:pass@host:port", "socks5://host:port", or a launch() proxy dict.
    Other keyword arguments go to curl_cffi's Session (timeout, verify...).
    """

    def __init__(self, context: Any = None, *, fingerprint: Any = None, identity: Optional[Identity] = None,
                 proxy: Union[str, Mapping[str, str], None] = None, impersonate: Optional[str] = None, **options: Any):
        if identity is None and fingerprint is None:
            if context is None:
                raise ValueError("Session needs a browser context, a fingerprint or an identity")
            identity = self._probe(context)
        super().__init__(identity, fingerprint, impersonate)
        self.context = context
        self.cookies = CookieJar()
        self.curl = curl_requests.Session(impersonate=self.impersonate, proxy=_proxy_url(proxy), default_headers=False,
                                          discard_cookies=True, allow_redirects=False, **options)

    @staticmethod
    def _probe(context: Any) -> Identity:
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

    def request(self, method: str, url: str, *, params: Any = None, data: Any = None, json: Any = None, content: Any = None,
                headers: Optional[Mapping[str, str]] = None, mode: Optional[str] = None, referer: Optional[str] = None,
                allow_redirects: bool = True, max_redirects: int = 20, **options: Any):
        """A request; mode is "navigate" (as a typed URL, a link or a form) or "fetch" (as fetch()).

        By default GET navigates and the other methods fetch. referer is the page the request
        comes from (Sec-Fetch-Site, Referer and Origin follow it); None for a typed URL.
        """
        method = method.upper()
        mode = mode or ("navigate" if method == "GET" else "fetch")
        content_type = self._content_type(data, json, content, headers)
        history = []
        site = None
        for _ in range(max_redirects + 1):
            request_headers = self._headers(method, url, mode, referer, content_type,
                                            headers, self._cookies_for(url), site)
            response = self.curl.request(method, url, params=params, data=data, json=json, content=content,
                                         **self._order(url, request_headers, options))
            params = None
            self._store(response.url, response)
            if not allow_redirects or response.status_code not in REDIRECTS or "location" not in response.headers:
                break
            history.append(response)
            # A redirect keeps the most cross-site value of the chain.
            hop_site = fetch_site(urljoin(response.url, response.headers["location"]), response.url)
            site = max((site or fetch_site(url, referer)), hop_site,
                       key=["none", "same-origin", "same-site", "cross-site"].index) if referer else (site or "none")
            method, url, data, json, content = self._next(method, response, data, json, content)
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

    def close(self) -> None:
        self.curl.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


class AsyncSession(_Base):
    """Session for the async API: AsyncSession.create(context, ...) (the probe is awaited)."""

    def __init__(self, context: Any = None, *, fingerprint: Any = None, identity: Optional[Identity] = None,
                 proxy: Union[str, Mapping[str, str], None] = None, impersonate: Optional[str] = None, **options: Any):
        if identity is None and fingerprint is None:
            raise ValueError("Use await AsyncSession.create(context) to read the headers of a context")
        super().__init__(identity, fingerprint, impersonate)
        self.context = context
        self.cookies = CookieJar()
        self.curl = curl_requests.AsyncSession(impersonate=self.impersonate, proxy=_proxy_url(proxy), default_headers=False,
                                               discard_cookies=True, allow_redirects=False, **options)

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

    async def request(self, method: str, url: str, *, params: Any = None, data: Any = None, json: Any = None,
                      content: Any = None, headers: Optional[Mapping[str, str]] = None, mode: Optional[str] = None,
                      referer: Optional[str] = None, allow_redirects: bool = True, max_redirects: int = 20, **options: Any):
        method = method.upper()
        mode = mode or ("navigate" if method == "GET" else "fetch")
        content_type = self._content_type(data, json, content, headers)
        history = []
        site = None
        for _ in range(max_redirects + 1):
            request_headers = self._headers(method, url, mode, referer, content_type,
                                            headers, await self._cookies_for(url), site)
            response = await self.curl.request(method, url, params=params, data=data, json=json, content=content,
                                               **self._order(url, request_headers, options))
            params = None
            await self._store(response.url, response)
            if not allow_redirects or response.status_code not in REDIRECTS or "location" not in response.headers:
                break
            history.append(response)
            hop_site = fetch_site(urljoin(response.url, response.headers["location"]), response.url)
            site = max((site or fetch_site(url, referer)), hop_site,
                       key=["none", "same-origin", "same-site", "cross-site"].index) if referer else (site or "none")
            method, url, data, json, content = self._next(method, response, data, json, content)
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

    async def close(self) -> None:
        await self.curl.close()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close()
