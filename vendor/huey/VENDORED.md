# huey (vendored)

[huey](https://github.com/coleifer/huey), MIT (see `LICENSE`). This is the `huey` package at commit
`110e078`, the `3.5.5` tag and the head of `master` (version 3.5.5), including `contrib/` and its
templates. The package's own tests (`huey/tests`) and the repository's docs, examples and CI are
left out.

The files are unchanged. The builder copies them into the wheel as `stealthwright.huey` (the
templates as they are) and changes two things on the way:

- The absolute imports: `from huey...` becomes `from stealthwright.huey...`.
- The Django app (`contrib/djhuey`) names its modules in strings, so the builder changes those two
  strings to name the copy:
  - `default_backend_path = 'huey.RedisHuey'` becomes `'stealthwright.huey.RedisHuey'`;
  - in `contrib/djhuey/stats/apps.py`, `name = 'huey.contrib.djhuey.stats'` becomes
    `'stealthwright.huey.contrib.djhuey.stats'`.
  - In Django, `INSTALLED_APPS` then takes `stealthwright.huey.contrib.djhuey`.

The core uses only the standard library (SQLite, memory and file storage), so it needs no extra.
The other storages and contrib modules need packages the user installs:

- Redis needs `redis`;
- Postgres needs `psycopg`;
- `CySqliteHuey` needs `cysqlite`;
- the stats need `peewee`;
- `contrib.mini` needs `gevent`.

The consumer, the `huey_consumer` script of the project, is
`python -m stealthwright.huey.bin.huey_consumer`.

`stealthwright.tasks.browser_task(huey, ...)` builds on it. It makes browser tasks: each worker keeps
its own browser, and each task gets a new page in a new context.
