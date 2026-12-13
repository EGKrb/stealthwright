# geoip2 (vendored)

MaxMind's official Python library, [GeoIP2-python](https://github.com/maxmind/GeoIP2-python),
Apache-2.0 (see `LICENSE`). It is the whole `geoip2` package (`src/geoip2`) at commit `39d49cd`,
whose `src` is unchanged since the `v5.4.0` tag (version 5.4.0). The repository's tests, docs and CI
are left out.

The files are unchanged. The builder copies them into the wheel as `stealthwright.geoip2` and
changes two things on the way:

- The absolute imports. `from geoip2.x import ...` becomes `from stealthwright.geoip2.x import ...`.
  `import geoip2` becomes `from stealthwright import geoip2 as geoip2`. `import geoip2.x` becomes
  `import stealthwright.geoip2.x` followed by that same line, so the code that names `geoip2.x`
  still works.
- In `__init__.py`, `__version__ = version("geoip2")` becomes `__version__ = '5.4.0'`.
  `importlib.metadata` cannot find a `geoip2` distribution that is not installed as one. The
  builder's `GEOIP2_VERSION` holds that value: change it when this copy is updated.

`stealthwright.fingerprint.locate(maxmind=(account_id, license_key))` (and
`generate(proxy=..., maxmind=...)`) asks MaxMind's web service through it, over the same proxy as
the browser. It uses the free GeoLite service by default; `maxmind_host="geoip.maxmind.com"` selects
GeoIP2. It needs `requests`, `aiohttp` and `maxminddb`, installed with the `geoip2` extra:
`pip install stealthwright[geoip2]`.
