"""Fetching the Playwright wheel from PyPI and writing the stealthwright wheel."""

from __future__ import annotations

import base64
import hashlib
import json
import platform
import stat
import sys
import urllib.request
import zipfile
from pathlib import Path

from . import __version__ as builder_version

USER_AGENT = f"stealthwright-builder/{builder_version}"


def current_platform_tag() -> str:
    machine = platform.machine().lower()
    if sys.platform == "win32":
        return "win_arm64" if machine in ("arm64", "aarch64") else "win_amd64"
    if sys.platform == "darwin":
        return "macosx_11_0_arm64" if machine in ("arm64", "aarch64") else "macosx_10_13_x86_64"
    return "manylinux_2_17_aarch64" if machine in ("arm64", "aarch64") else "manylinux1_x86_64"


def _get(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.read()


def latest_playwright_version() -> str:
    return json.loads(_get("https://pypi.org/pypi/playwright/json"))["info"]["version"]


def download_playwright_wheel(version: str, platform_tag: str, directory: Path) -> Path:
    release = json.loads(_get(f"https://pypi.org/pypi/playwright/{version}/json"))
    wheels = [f for f in release["urls"] if f["packagetype"] == "bdist_wheel" and f["filename"].endswith(f"-{platform_tag}.whl")]
    if not wheels:
        available = ", ".join(f["filename"] for f in release["urls"])
        raise SystemExit(f"No playwright {version} wheel for {platform_tag}. Available: {available}")
    wheel = wheels[0]
    target = directory / wheel["filename"]
    if not target.exists() or hashlib.sha256(target.read_bytes()).hexdigest() != wheel["digests"]["sha256"]:
        data = _get(wheel["url"])
        if hashlib.sha256(data).hexdigest() != wheel["digests"]["sha256"]:
            raise SystemExit(f"sha256 mismatch for {wheel['filename']}")
        target.write_bytes(data)
    return target


def wheel_tags(wheel: Path) -> tuple[str, str]:
    """Version and tag of a wheel file name: playwright-1.66.0-py3-none-win_amd64.whl."""
    _, version, *tag = wheel.stem.split("-")
    return version, "-".join(tag)


def _record_hash(data: bytes) -> str:
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()


def write_wheel(package_dir: Path, version: str, tag: str, requires: list[str], requires_python: str,
                licenses: dict[str, bytes], readme: str, out_dir: Path, extras: list[str] = ()) -> Path:
    name = package_dir.name
    dist_info = f"{name}-{version}.dist-info"
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / f"{name}-{version}-{tag}.whl"
    metadata = "\n".join([
        "Metadata-Version: 2.1",
        f"Name: {name}",
        f"Version: {version}",
        "Summary: Playwright for Python with a Chromium driver that automation detection does not see.",
        "License: Apache-2.0",
        f"Requires-Python: {requires_python}",
        *(f"Requires-Dist: {r}" for r in requires),
        *(f"Provides-Extra: {e}" for e in extras),
        "Description-Content-Type: text/markdown",
        "",
        readme,
    ])
    files: dict[str, bytes] = {
        f"{dist_info}/METADATA": metadata.encode(),
        f"{dist_info}/WHEEL": (
            f"Wheel-Version: 1.0\nGenerator: stealthwright-builder {builder_version}\nRoot-Is-Purelib: false\nTag: {tag}\n"
        ).encode(),
        f"{dist_info}/entry_points.txt": (
            f"[console_scripts]\n{name} = {name}.__main__:main\n\n"
            f"[pyinstaller40]\nhook-dirs = {name}._impl.__pyinstaller:get_hook_dirs\n"
        ).encode(),
        f"{dist_info}/top_level.txt": f"{name}\n".encode(),
    }
    for license_name, data in licenses.items():
        files[f"{dist_info}/licenses/{license_name}"] = data
    record = []
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(package_dir.rglob("*")):
            if path.is_dir() or "__pycache__" in path.parts:
                continue
            arcname = path.relative_to(package_dir.parent).as_posix()
            data = path.read_bytes()
            info = zipfile.ZipInfo(arcname, date_time=(2020, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            # Keeps the executable bit of node on Linux and macOS: pip and uv set it only for an entry
            # of a Unix system whose mode says a regular file (S_IFREG).
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | (0o755 if path.name in ("node", "xdg-open", "mubeng") else 0o644)) << 16
            archive.writestr(info, data)
            record.append(f"{arcname},{_record_hash(data)},{len(data)}")
        for arcname, data in files.items():
            archive.writestr(arcname, data)
            record.append(f"{arcname},{_record_hash(data)},{len(data)}")
        record.append(f"{dist_info}/RECORD,,")
        archive.writestr(f"{dist_info}/RECORD", "\n".join(record) + "\n")
    return target
