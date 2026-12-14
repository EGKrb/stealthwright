"""A pool of proxies: which ones answer, where they are, and one for each browser or context.

    from stealthwright.proxies import ProxyPool

    pool = ProxyPool.from_file("proxies.txt")     # one URL per line, http://user:pass@host:port
    pool.check(countries=["DE", "FR"])            # keeps the live ones of these countries
    proxy = pool.next()
    context = browser.new_context(**proxy.context_options())   # the proxy, and its timezone

check() runs mubeng (https://github.com/mubeng/mubeng), an executable: the mubeng argument, the
STEALTHWRIGHT_MUBENG environment variable, the one of the wheel if it was built with it, or the PATH.

Only mubeng's checker is used, never its rotating proxy server (mubeng -a). That server decrypts
HTTPS and sends it again with Go's TLS, without verifying certificates, and adds X-Forwarded-For:
the sites would no longer see the browser. Here the browser connects to the proxy itself, and the
rotation is by context, a visitor who changes address at each request being no visitor.
"""

import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Union
from urllib.parse import quote, unquote, urlsplit

__all__ = ["NoProxyLeft", "Proxy", "ProxyPool", "find_mubeng"]

SCHEMES = ("http", "https", "socks4", "socks5")
_FIELDS = ("ip", "country", "region", "city", "timezone", "org", "duration")
_PACKAGED = Path(__file__).parent / "_mubeng" / ("mubeng.exe" if sys.platform == "win32" else "mubeng")
_SEPARATOR = "\x1f"
_MARK = "stealthwright-live"
_FORMAT = _SEPARATOR.join([_MARK, *("{{" + name + "}}" for name in _FIELDS)])
_UNITS = {"h": 3600.0, "m": 60.0, "s": 1.0, "ms": 1e-3, "µs": 1e-6, "ns": 1e-9}


class NoProxyLeft(RuntimeError):
    """The pool is empty."""


@dataclass(frozen=True)
class Proxy:
    """A proxy; what check() learned of its exit address is None before."""

    server: str  # scheme://host:port, without credentials
    username: Optional[str] = None
    password: Optional[str] = field(default=None, repr=False)
    ip: Optional[str] = field(default=None, compare=False)
    country: Optional[str] = field(default=None, compare=False)
    region: Optional[str] = field(default=None, compare=False)
    city: Optional[str] = field(default=None, compare=False)
    timezone: Optional[str] = field(default=None, compare=False)
    org: Optional[str] = field(default=None, compare=False)
    duration: Optional[float] = field(default=None, compare=False)  # seconds

    @classmethod
    def parse(cls, text: str) -> "Proxy":
        """A proxy URL; without a scheme, an HTTP proxy. The errors do not show its credentials."""
        text = text.strip()
        # mubeng replaces {{NAME}} by an environment variable: a list from elsewhere could read them.
        if "{{" in text or "}}" in text:
            raise ValueError("a proxy URL cannot hold a {{template}}")
        parts = urlsplit(text if "://" in text else "http://" + text)
        try:
            port = parts.port
        except ValueError:
            port = None
        if parts.scheme not in SCHEMES or not parts.hostname or not port:
            raise ValueError(f"not a proxy URL ({', '.join(SCHEMES)}, with a host and a port)")
        host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
        return cls(server=f"{parts.scheme}://{host}:{port}",
                   username=unquote(parts.username) if parts.username else None,
                   password=unquote(parts.password) if parts.password else None)

    @property
    def url(self) -> str:
        """The URL with the credentials."""
        if not self.username:
            return self.server
        scheme, rest = self.server.split("://", 1)
        return f"{scheme}://{quote(self.username, safe='')}:{quote(self.password or '', safe='')}@{rest}"

    @property
    def settings(self) -> Dict[str, str]:
        """The proxy option of launch(), new_context(), stealthwright.http and fingerprint."""
        settings = {"server": self.server}
        if self.username:
            settings["username"] = self.username
            settings["password"] = self.password or ""
        return settings

    def context_options(self) -> Dict[str, Any]:
        """new_context() options: the proxy, and the timezone of its exit address when known."""
        options: Dict[str, Any] = {"proxy": self.settings}
        if self.timezone:
            options["timezone_id"] = self.timezone
        return options


def find_mubeng(path: Union[str, "os.PathLike[str]", None] = None) -> str:
    """The mubeng executable: path, else STEALTHWRIGHT_MUBENG, else the one of the wheel, else of the PATH."""
    wanted = path or os.environ.get("STEALTHWRIGHT_MUBENG")
    if not wanted and _PACKAGED.exists():
        return str(_PACKAGED)
    found = shutil.which(os.fspath(wanted) if wanted else "mubeng")
    if found is None:
        raise FileNotFoundError(f"mubeng not found ({wanted or 'on the PATH'}): install it from https://github.com/mubeng/mubeng, "
                                "or give its path with mubeng= or STEALTHWRIGHT_MUBENG")
    return found


def _seconds(duration: str) -> Optional[float]:
    """A Go duration: 245ms, 1.2s, 1m2.5s."""
    found = re.findall(r"([\d.]+)(ms|µs|ns|h|m|s)", duration)
    return sum(float(value) * _UNITS[unit] for value, unit in found) if found else None


def _check(executable: str, proxy: Proxy, timeout: float) -> Optional[Proxy]:
    """The proxy with its exit address, or None if it does not answer.

    One process by proxy: mubeng's parallel checks share one HTTP client and one result, so that a
    proxy can be given the address of another. The credentials go by a private file, not by the
    command line, and the process gets none of this one's environment variables."""
    descriptor, name = tempfile.mkstemp(prefix="stealthwright-proxy-")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            file.write(proxy.url + "\n")
        environment = {key: os.environ[key] for key in ("SYSTEMROOT", "TEMP", "TMP", "TMPDIR") if key in os.environ}
        try:
            done = subprocess.run(
                [executable, "--file", name, "--check", "--goroutine", "1", "--timeout", f"{int(timeout * 1000)}ms",
                 "--output-format", _FORMAT],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=environment,
                timeout=timeout + 15, creationflags=0x08000000 if sys.platform == "win32" else 0)  # CREATE_NO_WINDOW
        except subprocess.TimeoutExpired:
            return None
    finally:
        os.unlink(name)
    for line in done.stdout.decode("utf-8", "replace").split("\n"):
        mark, *values = line.rstrip("\r").split(_SEPARATOR)
        if mark == _MARK and len(values) == len(_FIELDS) and values[0]:
            found: Dict[str, Any] = {key: value or None for key, value in zip(_FIELDS, values)}
            found["duration"] = _seconds(values[-1])
            return replace(proxy, **found)
    return None


class ProxyPool:
    """Proxies handed out in turn (method "sequential") or at "random"; safe between threads."""

    def __init__(self, proxies: Iterable[Union[str, Proxy]], *, method: str = "sequential"):
        if method not in ("sequential", "random"):
            raise ValueError('method is "sequential" or "random"')
        self.method = method
        parsed = (proxy if isinstance(proxy, Proxy) else Proxy.parse(proxy) for proxy in proxies)
        self._proxies: List[Proxy] = list(dict.fromkeys(parsed))
        self._index = 0
        self._lock = threading.Lock()

    @classmethod
    def from_file(cls, path: Union[str, "os.PathLike[str]"], *, method: str = "sequential") -> "ProxyPool":
        """A file of proxy URLs, one per line; empty lines and lines starting with # are skipped."""
        proxies = []
        for number, line in enumerate(Path(path).read_text(encoding="utf-8-sig").splitlines(), 1):
            if line.strip() and not line.lstrip().startswith("#"):
                try:
                    proxies.append(Proxy.parse(line))
                except ValueError as error:
                    raise ValueError(f"{path}, line {number}: {error}") from None
        return cls(proxies, method=method)

    @property
    def proxies(self) -> List[Proxy]:
        with self._lock:
            return list(self._proxies)

    def __len__(self) -> int:
        with self._lock:
            return len(self._proxies)

    def next(self) -> Proxy:
        """The next proxy; NoProxyLeft when there is none."""
        with self._lock:
            if not self._proxies:
                raise NoProxyLeft("no proxy left in the pool")
            if self.method == "random":
                return random.choice(self._proxies)
            proxy = self._proxies[self._index % len(self._proxies)]
            self._index = (self._index + 1) % len(self._proxies)
            return proxy

    def remove(self, proxy: Proxy) -> None:
        """Takes a proxy out of the pool (nothing if it is already gone)."""
        with self._lock:
            if proxy in self._proxies:
                index = self._proxies.index(proxy)
                del self._proxies[index]
                if index < self._index:  # the turn of the others does not change
                    self._index -= 1

    def check(self, *, countries: Optional[Sequence[str]] = None, timeout: float = 15, workers: int = 20,
              mubeng: Union[str, "os.PathLike[str]", None] = None) -> List[Proxy]:
        """Asks ipinfo.io for its address through each proxy, with mubeng, and keeps in the pool
        those that answer (of these countries: ISO codes, "DE"); returns them, with what they learned.

        The check does not verify certificates: a proxy that answers is not a proxy to trust, and it
        could lie about its location."""
        executable = find_mubeng(mubeng)
        wanted = {country.strip().upper() for country in countries} if countries else None
        before = self.proxies
        with ThreadPoolExecutor(max(1, workers)) as threads:
            results = list(threads.map(lambda proxy: _check(executable, proxy, timeout), before))
        live = [proxy for proxy in results if proxy is not None and (wanted is None or proxy.country in wanted)]
        with self._lock:
            self._proxies = live
            self._index = 0
        return list(live)
