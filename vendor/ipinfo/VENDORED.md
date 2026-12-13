# ipinfo (vendored)

The official Python library of [IPinfo](https://github.com/ipinfo/python), Apache-2.0 (see
`LICENSE`), taken from commit `6895083` (version 5.6.0): the whole `ipinfo` package.

The files are unchanged, and their imports are all relative. The builder copies them into the wheel
as `stealthwright.ipinfo`. The repository's tests, scripts and CI are left out.

`stealthwright.fingerprint.locate(token=...)` (and `generate(proxy=..., ipinfo_token=...)`) asks
IPinfo's API through it, over the same proxy as the browser, instead of loading a free lookup page
in a browser. It needs `requests`, `cachetools` and `aiohttp`, installed with the `ipinfo` extra:
`pip install stealthwright[ipinfo]`.
