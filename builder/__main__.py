"""stealthwright-build: downloads a Playwright wheel, patches it and writes the stealthwright wheel.

    python -m builder                      # latest Playwright, this platform
    python -m builder --playwright 1.66.0 --platform manylinux1_x86_64
    python -m builder --wheel playwright-1.66.0-py3-none-win_amd64.whl
"""

from __future__ import annotations

import argparse
import email
import json
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

from . import __version__
from .jspatch import patch_bundle
from .pypatch import PACKAGE, patch_client
from .wheel import current_platform_tag, download_playwright_wheel, latest_playwright_version, wheel_tags, write_wheel

ROOT = Path(__file__).resolve().parent.parent

# stealthwright.fingerprint and the browserforge generator it draws from, with its data package.
FINGERPRINT_REQUIRES = [
    'apify_fingerprint_datapoints; extra == "fingerprint"',
]
# stealthwright.http: requests with the browser's TLS fingerprint, headers and cookies; Brotli
# and zstd to read the bodies Chrome keeps encoded in its cache (zstd is in Python from 3.14).
HTTP_REQUIRES = [
    'curl_cffi>=0.17; extra == "http"',
    'brotli>=1.1; extra == "http"',
    'zstandard>=0.22; python_version < "3.14" and extra == "http"',
]
# stealthwright.ipinfo, IPinfo's library (vendored), used by fingerprint.locate(token=...); the
# socks extra of requests for SOCKS proxies.
IPINFO_REQUIRES = [
    'requests[socks]>=2.18.4,<3; extra == "ipinfo"',
    'cachetools>=4.2,<9; extra == "ipinfo"',
    'aiohttp>=3,<4; extra == "ipinfo"',
]
# stealthwright.geoip2, MaxMind's GeoIP2 library (vendored), used by fingerprint.locate(maxmind=...);
# its own bounds, and the socks extra of requests for SOCKS proxies.
GEOIP2_REQUIRES = [
    'requests[socks]>=2.24.0,<3; extra == "geoip2"',
    'aiohttp>=3.14.1,<4; extra == "geoip2"',
    'maxminddb>=3.3.0,<4; extra == "geoip2"',
]
# stealthwright.apscheduler, APScheduler 3 (vendored), used by stealthwright.schedules: its dependency.
APSCHEDULER_REQUIRES = ['tzlocal>=3.0; extra == "apscheduler"']
APSCHEDULER_VERSION = "3.11.3"
# Its plugins (the aliases "interval", "cron", "threadpool", "memory"...): the entry points of its
# pyproject.toml, which only an installed APScheduler has; the copy gets them written in.
APSCHEDULER_PLUGINS = {
    "triggers": {
        "calendarinterval": "triggers.calendarinterval:CalendarIntervalTrigger",
        "date": "triggers.date:DateTrigger",
        "interval": "triggers.interval:IntervalTrigger",
        "cron": "triggers.cron:CronTrigger",
        "and": "triggers.combining:AndTrigger",
        "or": "triggers.combining:OrTrigger",
    },
    "executors": {
        "debug": "executors.debug:DebugExecutor",
        "threadpool": "executors.pool:ThreadPoolExecutor",
        "processpool": "executors.pool:ProcessPoolExecutor",
        "asyncio": "executors.asyncio:AsyncIOExecutor",
        "gevent": "executors.gevent:GeventExecutor",
        "tornado": "executors.tornado:TornadoExecutor",
        "twisted": "executors.twisted:TwistedExecutor",
    },
    "jobstores": {
        "memory": "jobstores.memory:MemoryJobStore",
        "sqlalchemy": "jobstores.sqlalchemy:SQLAlchemyJobStore",
        "mongodb": "jobstores.mongodb:MongoDBJobStore",
        "rethinkdb": "jobstores.rethinkdb:RethinkDBJobStore",
        "redis": "jobstores.redis:RedisJobStore",
        "zookeeper": "jobstores.zookeeper:ZooKeeperJobStore",
        "etcd": "jobstores.etcd:EtcdJobStore",
    },
}
APSCHEDULER_PLUGIN_LOOKUP = """\
    # The `group=...` API is only available in the backport, used in <=3.7, and in std>=3.10.
    if (3, 8) <= sys.version_info < (3, 10):
        _trigger_plugins = {
            ep.name: ep for ep in entry_points()["apscheduler.triggers"]
        }
        _executor_plugins = {
            ep.name: ep for ep in entry_points()["apscheduler.executors"]
        }
        _jobstore_plugins = {
            ep.name: ep for ep in entry_points()["apscheduler.jobstores"]
        }
    else:
        _trigger_plugins = {
            ep.name: ep for ep in entry_points(group="apscheduler.triggers")
        }
        _executor_plugins = {
            ep.name: ep for ep in entry_points(group="apscheduler.executors")
        }
        _jobstore_plugins = {
            ep.name: ep for ep in entry_points(group="apscheduler.jobstores")
        }
"""


def apscheduler_replace() -> dict[str, list[tuple[str, str]]]:
    """The version, and the plugins written in as the entry points they are, naming the copy."""
    lines = ["    # stealthwright: the entry points of APScheduler's pyproject.toml, for this copy.\n"]
    for kind, plugins in APSCHEDULER_PLUGINS.items():
        attribute = {"triggers": "_trigger_plugins", "executors": "_executor_plugins", "jobstores": "_jobstore_plugins"}[kind]
        lines.append(f"    {attribute} = {{\n        name: EntryPoint(name, value, {f'apscheduler.{kind}'!r})\n"
                     "        for name, value in (\n")
        lines += [f"            ({name!r}, {f'stealthwright.apscheduler.{value}'!r}),\n" for name, value in plugins.items()]
        lines.append("        )\n    }\n")
    return {
        "__init__.py": [('importlib_metadata.version("APScheduler").split("-")[0]', repr(APSCHEDULER_VERSION))],
        "schedulers/base.py": [
            ("from importlib.metadata import entry_points\n", "from importlib.metadata import EntryPoint, entry_points\n"),
            (APSCHEDULER_PLUGIN_LOOKUP, "".join(lines)),
        ],
    }


# GeoIP2 reads its version from its installed metadata, which a vendored copy has none of.
GEOIP2_VERSION = "5.4.0"
# Same for PyrateLimiter (vendored, standard library only: no extra), used by stealthwright.http's
# rate_limit=: its commit 8caa30d, numbered as its build (uv-dynamic-versioning) numbers it.
PYRATE_LIMITER_VERSION = "4.6.0.post6.dev0+8caa30d"
# huey (vendored, standard library only: no extra), used by stealthwright.tasks: its Django apps
# name their modules in strings, which must name the copy.
HUEY_REPLACE = {
    "contrib/djhuey/__init__.py": ("default_backend_path = 'huey.RedisHuey'",
                                   "default_backend_path = 'stealthwright.huey.RedisHuey'"),
    "contrib/djhuey/stats/apps.py": ("name = 'huey.contrib.djhuey.stats'", "name = 'stealthwright.huey.contrib.djhuey.stats'"),
}


def add_vendored(package: Path, name: str, module: str,
                 replace: dict[str, tuple[str, str] | list[tuple[str, str]]] | None = None) -> dict[str, bytes]:
    """Copies vendor/<name> into the package as <module>: its Python files with their absolute
    imports of <name> rewritten (and the replace texts, by path in vendor/<name>, changed: each must
    be found once), its other files (templates, py.typed) as they are. Returns its license for the
    wheel."""
    vendor = ROOT / "vendor" / name
    target = package / module
    replace = {path: [changes] if isinstance(changes, tuple) else list(changes) for path, changes in (replace or {}).items()}
    inside = f"{package.name}.{module}"
    for source in sorted(vendor.rglob("*")):
        relative = source.relative_to(vendor)
        if not source.is_file() or "__pycache__" in relative.parts or relative.as_posix() in ("VENDORED.md", "LICENSE"):
            continue
        destination = target / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        if source.suffix != ".py":
            shutil.copyfile(source, destination)
            continue
        text = source.read_text(encoding="utf-8")
        text = re.sub(rf"^(\s*from\s+){name}(?=[.\s])", rf"\g<1>{inside}", text, flags=re.M)
        # import name -> the package bound to name; import name.x -> the same, x loaded.
        text = re.sub(rf"^([ \t]*)import {name}$", rf"\g<1>from {package.name} import {module} as {name}", text, flags=re.M)
        text = re.sub(rf"^([ \t]*)import {name}\.([\w.]+)$",
                      rf"\g<1>import {inside}.\g<2>\n\g<1>from {package.name} import {module} as {name}", text, flags=re.M)
        if re.search(rf"^\s*(from|import)\s+{name}\b", text, flags=re.M):
            raise RuntimeError(f"{name} import left in {source}")
        for old, new in replace.pop(relative.as_posix(), []):
            if text.count(old) != 1:
                raise RuntimeError(f"{old!r} not found once in {source}")
            text = text.replace(old, new)
        destination.write_text(text, encoding="utf-8")
    if replace:
        raise RuntimeError(f"no such files in vendor/{name}: {sorted(replace)}")
    license_text = (vendor / "LICENSE").read_bytes()
    (target / "LICENSE").write_bytes(license_text)
    return {f"{name}/LICENSE": license_text}


def add_fingerprint(package: Path) -> dict[str, bytes]:
    """Copies the addons and the vendored browserforge generator, ipinfo, geoip2, pyrate_limiter,
    huey and apscheduler libraries into the package; returns their licenses."""
    for addon in sorted((ROOT / "addons").glob("*.py")):
        shutil.copyfile(addon, package / addon.name)
    licenses = add_vendored(package, "browserforge", "_browserforge")
    (package / "_browserforge" / "__init__.py").write_text(
        '"""browserforge\'s fingerprint generator (Apache-2.0), vendored: see LICENSE."""\n', encoding="utf-8")
    # The ipinfo package keeps its own __init__.py (it exports the handlers).
    licenses.update(add_vendored(package, "ipinfo", "ipinfo"))
    licenses.update(add_vendored(package, "geoip2", "geoip2",
                                 {"__init__.py": ('version("geoip2")', repr(GEOIP2_VERSION))}))
    licenses.update(add_vendored(package, "pyrate_limiter", "pyrate_limiter", {"_version.py": (
        "importlib.metadata.version(__package__ or __name__)", repr(PYRATE_LIMITER_VERSION))}))
    licenses.update(add_vendored(package, "huey", "huey", HUEY_REPLACE))
    licenses.update(add_vendored(package, "apscheduler", "apscheduler", apscheduler_replace()))
    return licenses


# Of vendor/mubeng, as `git describe` says it upstream.
MUBENG_VERSION = "v0.23.0-2-g963b14d"


def go_platform(platform_tag: str) -> dict[str, str]:
    """GOOS and GOARCH of a wheel platform tag."""
    systems = {"win": "windows", "macosx": "darwin", "manylinux": "linux"}
    system = next((goos for prefix, goos in systems.items() if platform_tag.startswith(prefix)), None)
    machines = {"amd64": "amd64", "x86_64": "amd64", "arm64": "arm64", "aarch64": "arm64"}
    machine = next((goarch for suffix, goarch in machines.items() if platform_tag.endswith(suffix)), None)
    if system is None or machine is None:
        raise SystemExit(f"mubeng: no Go platform known for {platform_tag}; --no-mubeng builds the wheel without it")
    return {"GOOS": system, "GOARCH": machine}


def add_mubeng(package: Path, platform_tag: str) -> dict[str, bytes]:
    """Compiles vendor/mubeng into the package; returns its licenses and those of the Go modules in it."""
    source = ROOT / "vendor" / "mubeng"
    if shutil.which("go") is None:
        raise SystemExit("mubeng is compiled with Go, which is not on the PATH: install it from https://go.dev/dl/, "
                         "or build the wheel without mubeng with --no-mubeng")
    platform = go_platform(platform_tag)
    environment = {**os.environ, **platform, "CGO_ENABLED": "0"}

    def go(*arguments: str) -> str:
        # In its directory: go.mod chooses the version of Go.
        done = subprocess.run(["go", *arguments], cwd=source, env=environment, capture_output=True, encoding="utf-8")
        if done.returncode:
            raise SystemExit(f"mubeng: go {arguments[0]} failed\n{done.stderr}")
        return done.stdout

    executable = package / "_mubeng" / ("mubeng.exe" if platform["GOOS"] == "windows" else "mubeng")
    go("build", "-trimpath", "-buildvcs=false", "-ldflags", f"-s -w -X github.com/mubeng/mubeng/common.Version={MUBENG_VERSION}",
       "-o", str(executable), ".")
    licenses = {f"mubeng/{name}": (source / name).read_bytes() for name in ("LICENSE", "NOTICE")}
    modules = Path(go("env", "GOMODCACHE").strip())
    sources = {"go": Path(go("env", "GOROOT").strip())}
    for line in go("version", "-m", str(executable)).splitlines():
        kind, *rest = line.split() or [""]
        if kind in ("dep", "=>"):
            name, version = rest[:2]
            # The module cache writes an upper case letter as ! and the lower case one.
            escaped = re.sub("[A-Z]", lambda letter: "!" + letter[0].lower(), f"{name}@{version}")
            sources[name] = modules / escaped
    for name, directory in sources.items():
        found = [p for p in directory.iterdir() if p.is_file() and re.match(r"(LICEN[CS]E|COPYING|NOTICE)", p.name, re.I)]
        if not found:
            print(f"mubeng: no license file in {name}")
        for path in found:
            licenses[f"mubeng/modules/{name}/{path.name}"] = path.read_bytes()
    return licenses


def build(source_wheel: Path, out_dir: Path, mubeng: bool = True, post: int = 0) -> Path:
    version, tag = wheel_tags(source_wheel)
    with tempfile.TemporaryDirectory(prefix="stealthwright-") as work:
        work_dir = Path(work)
        with zipfile.ZipFile(source_wheel) as archive:
            archive.extractall(work_dir)
        dist_info = next(work_dir.glob("playwright-*.dist-info"))
        metadata = email.message_from_string((dist_info / "METADATA").read_text(encoding="utf-8"))
        licenses = {p.relative_to(dist_info).as_posix().removeprefix("licenses/"): p.read_bytes()
                    for p in dist_info.rglob("*") if p.is_file() and ("LICENSE" in p.name.upper() or "NOTICE" in p.name.upper())}

        bundle_path = work_dir / "playwright" / "driver" / "package" / "lib" / "coreBundle.js"
        bundle, report = patch_bundle(bundle_path.read_text(encoding="utf-8"))
        bundle_path.write_text(bundle, encoding="utf-8")

        package = patch_client(work_dir)
        licenses.update(add_fingerprint(package))
        if mubeng:
            licenses.update(add_mubeng(package, tag.split("-", 2)[2]))
        (package / "_stealthwright.json").write_text(json.dumps({
            "builder": __version__,
            "playwright": version,
            "driver_patches": report.applied,
            "binding_name": report.binding_name,
            "binding_controller_name": report.controller_name,
        }, indent=2), encoding="utf-8")

        readme = (ROOT / "README.md").read_text(encoding="utf-8") if (ROOT / "README.md").exists() else ""
        wheel = write_wheel(
            package, f"{version}.post{post}" if post else version, tag,
            requires=[*(metadata.get_all("Requires-Dist") or []), *FINGERPRINT_REQUIRES, *HTTP_REQUIRES, *IPINFO_REQUIRES, *GEOIP2_REQUIRES, *APSCHEDULER_REQUIRES],
            extras=["fingerprint", "http", "ipinfo", "geoip2", "apscheduler"],
            requires_python=metadata.get("Requires-Python", ">=3.9"),
            licenses=licenses, readme=readme, out_dir=out_dir,
        )
    print(f"{len(report.applied)} driver patches applied, binding names {report.binding_name} / {report.controller_name}")
    return wheel


def main() -> None:
    parser = argparse.ArgumentParser(prog="stealthwright-build", description=__doc__.split("\n")[0])
    parser.add_argument("--playwright", help="Playwright version (default: the latest on PyPI)")
    parser.add_argument("--platform", default=current_platform_tag(), help="wheel platform tag (default: %(default)s)")
    parser.add_argument("--wheel", type=Path, help="a local playwright wheel instead of a download")
    parser.add_argument("--out", type=Path, default=ROOT / "dist", help="output directory (default: %(default)s)")
    parser.add_argument("--cache", type=Path, default=ROOT / ".cache", help="download cache (default: %(default)s)")
    parser.add_argument("--post", type=int, default=0, metavar="N",
                        help="number the wheel <playwright version>.postN: a later build for the same Playwright")
    parser.add_argument("--no-mubeng", action="store_true", help="leave out mubeng, which takes Go to compile")
    args = parser.parse_args()

    if args.wheel:
        source = args.wheel
    else:
        args.cache.mkdir(parents=True, exist_ok=True)
        version = args.playwright or latest_playwright_version()
        source = download_playwright_wheel(version, args.platform, args.cache)
    wheel = build(source, args.out, not args.no_mubeng, args.post)
    print(f"{PACKAGE} wheel: {wheel}")


if __name__ == "__main__":
    main()
