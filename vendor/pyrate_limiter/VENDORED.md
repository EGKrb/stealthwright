# pyrate_limiter (vendored)

[PyrateLimiter](https://github.com/vutran1710/PyrateLimiter), MIT (see `LICENSE`). This is the whole
`pyrate_limiter` package at commit `8caa30d`, the head of `master`. It is 6 commits after the `v4.6.0`
tag, and those commits change the package. The project's build (uv-dynamic-versioning) numbers that
commit `4.6.0.post6.dev0+8caa30d`. The repository's tests, docs, benchmarks and CI are left out.

The files are unchanged. The builder copies them into the wheel as `stealthwright.pyrate_limiter`
and changes two things on the way:

- The absolute imports: `from pyrate_limiter import ...` (in `limiter_factory.py` and `extras/`)
  becomes `from stealthwright.pyrate_limiter import ...`.
- In `_version.py`, `importlib.metadata.version(__package__ or __name__)` becomes
  `'4.6.0.post6.dev0+8caa30d'`. Without this change, a copy that is not installed as a distribution
  would report the version `0.0.0`. The builder's `PYRATE_LIMITER_VERSION` holds that value: change
  it when this copy is updated.

The core uses only the standard library, so it needs no extra. Some optional parts need other
packages, which the user installs:

- the Redis buckets need `redis`;
- the Postgres buckets need `psycopg[pool]`;
- the SQLite file lock needs `filelock`;
- the modules in `extras/` need `requests`, `aiohttp`, `httpx` or `httpx2`.

`stealthwright.http.Session(rate_limit=...)` and `AsyncSession(rate_limit=...)` use it. They take a
`Rate` or a list of `Rate`s, which gives one in-memory bucket per host, or a `Limiter` of the
caller's own, which is asked with the host as its name.
