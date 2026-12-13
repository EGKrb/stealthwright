# apscheduler (vendored)

[APScheduler](https://github.com/agronholm/apscheduler), MIT (see `LICENSE`, the repository's
`LICENSE.txt`). This is the `apscheduler` package (`src/apscheduler`) of version 3.11.3: the
`3.11.3` tag, commit `4308ec9`, the latest stable release on PyPI. It is not the `master` branch,
which is APScheduler 4, a pre-release. The repository's tests, docs, examples and CI are left out.

The files are unchanged. The builder copies them into the wheel as `stealthwright.apscheduler` and
changes three things on the way:

- The absolute imports: `from apscheduler...` becomes `from stealthwright.apscheduler...`.
- In `__init__.py`, `importlib_metadata.version("APScheduler").split("-")[0]` becomes `'3.11.3'`.
  Without this change, a copy that is not installed as a distribution would report the version
  `3.5.0`. The builder's `APSCHEDULER_VERSION` holds that value.
- The plugins. In `schedulers/base.py`, APScheduler finds the classes behind its aliases (`"interval"`,
  `"cron"`, `"threadpool"`, `"memory"`...) in the entry points of its installed distribution. The copy
  has none. It would find nothing, or the classes of another installed APScheduler. So the lookup is
  replaced by the same entry points, written in: those of the `pyproject.toml` of 3.11.3 (the
  builder's `APSCHEDULER_PLUGINS`), naming `stealthwright.apscheduler`. Other packages' plugins are
  not looked up; their classes would derive from another APScheduler anyway.

Logger names and the Redis job store's default keys (`apscheduler...`) are names, not modules, and
are kept as they are.

Its dependency (`tzlocal`) comes with the `apscheduler` extra: `pip install stealthwright[apscheduler]`.
The job stores and the other schedulers and executors need packages the user installs:

- the job stores need SQLAlchemy, pymongo, redis, rethinkdb, kazoo or etcd3;
- the other schedulers and executors need gevent, tornado, twisted or Qt.

`stealthwright.schedules.BrowserJobExecutor` builds on it. It is an executor whose threads each keep
their own browser, and each run of a job gets a new page in a new context.
