# apscheduler (vendored)

[APScheduler](https://github.com/agronholm/apscheduler), MIT (see `LICENSE`, the repository's
`LICENSE.txt`). This is the `apscheduler` package (`src/apscheduler`) at commit `a37e6c9`, the head of
`master`, 59 commits after the `4.0.0a6` tag. The project's build (setuptools_scm, `post-release`
scheme) numbers that commit `4.0.0a6.post59`.

**This is APScheduler 4, a pre-release.** Upstream warns that it may change in backwards incompatible
ways without a migration path, and that it should not be used in production. It needs Python 3.11
or later.

The repository's tests, docs, examples and CI are left out.

The files are unchanged. The builder copies them into the wheel as `stealthwright.apscheduler`
(`py.typed` included) and changes two things on the way:

- The absolute imports: `from apscheduler...` becomes `from stealthwright.apscheduler...`.
- In `__init__.py`, the package renames the classes it re-exports to its own name, which it finds by
  their modules' prefix. That prefix, `"apscheduler."`, becomes `"stealthwright.apscheduler."`.

The defaults `"apscheduler"` of the data store and event broker channel or database names are
names, not modules, and are kept as they are.

Its dependencies (`anyio`, `attrs`, `tenacity`, `tzlocal`) come with the `apscheduler` extra:
`pip install stealthwright[apscheduler]`. Other packages are installed by the user:

- the SQLAlchemy, MongoDB, asyncpg, psycopg, Redis and MQTT stores or brokers need their own drivers;
- the CBOR serializer needs `cbor2`;
- the Qt executor needs PySide6.

`stealthwright.schedules.BrowserJobExecutor` builds on it. It is a job executor whose threads each
keep their own browser, and each job gets a new page in a new context.
