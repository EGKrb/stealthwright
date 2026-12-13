"""stealthwright.huey: huey, vendored, and stealthwright.tasks: browser tasks run by its workers."""

import os
import sys
import threading

from conftest import CHANNEL, HEADLESS

from stealthwright import huey, tasks
from stealthwright.huey import MemoryHuey

LAUNCH = {"channel": CHANNEL, "headless": HEADLESS}


def in_new_thread(function):
    """Runs function in a thread of its own: the session's Sync API owns the main thread."""
    result, error = [], []

    def run():
        try:
            result.append(function())
        except BaseException as caught:  # noqa: BLE001
            error.append(caught)

    thread = threading.Thread(target=run)
    thread.start()
    thread.join(120)
    assert not thread.is_alive()
    if error:
        raise error[0]
    return result[0]


def test_vendored_library():
    """The package is huey's own, inside stealthwright, with its templates; its modules use it, not
    a huey of site-packages, and its Django apps name the copy."""
    from stealthwright.huey import api, constants, consumer
    from stealthwright.huey.contrib import asyncio as huey_asyncio

    root = os.path.dirname(huey.__file__)
    assert huey.__version__ == "3.5.5"
    assert root.endswith(os.path.join("stealthwright", "huey"))
    assert os.path.exists(os.path.join(root, "LICENSE"))
    assert api.Consumer is consumer.Consumer and huey.SqliteHuey is api.SqliteHuey
    assert huey_asyncio.EmptyData is constants.EmptyData
    assert "huey" not in sys.modules
    assert not os.path.exists(os.path.join(root, "tests"))
    for template in ("contrib/flask_admin/templates/admin/huey/dashboard.html",
                     "contrib/djhuey/stats/templates/admin/hueystats/dashboard.html"):
        assert os.path.isfile(os.path.join(root, *template.split("/")))
    with open(os.path.join(root, "contrib", "djhuey", "__init__.py"), encoding="utf-8") as file:
        assert "default_backend_path = 'stealthwright.huey.RedisHuey'" in file.read()
    with open(os.path.join(root, "contrib", "djhuey", "stats", "apps.py"), encoding="utf-8") as file:
        assert "name = 'stealthwright.huey.contrib.djhuey.stats'" in file.read()

    queue = MemoryHuey(immediate=True)

    @queue.task()
    def add(a, b):
        return a + b

    assert add(2, 3)() == 5


def test_browser_task_immediate(server):
    """In immediate mode the task runs in the caller's thread: a new context each time, one
    browser for the thread, closed by tasks.close()."""
    queue = MemoryHuey(immediate=True)
    seen = []

    @tasks.browser_task(queue, launch=LAUNCH, new_context={"locale": "de-DE"}, name="title")
    def title(page, url, suffix=""):
        seen.append((page.context.browser, page.context))
        page.goto(url)
        return page.title() + suffix + "|" + page.evaluate("navigator.language")

    def run():
        try:
            first = title(f"{server}/pages/app.html")()
            second = title(f"{server}/pages/app.html", suffix="!")()
            assert seen[0][0] is seen[1][0] is tasks.browser("chromium", **LAUNCH)
            assert seen[0][1] is not seen[1][1] and seen[0][1].pages == []  # closed after the task
            return first, second
        finally:
            tasks.close()

    first, second = in_new_thread(run)
    assert first.endswith("|de-DE") and second.endswith("!|de-DE")
    assert not seen[0][0].is_connected()


def test_browser_task_with_a_consumer(server, monkeypatch):
    """A real consumer with two worker threads: each launches its own browser, runs the tasks
    given to it, and closes its browser when the consumer stops."""
    queue = MemoryHuey()
    browsers = {}

    @tasks.browser_task(queue, launch=LAUNCH)
    def visit(page, url):
        page.goto(url)
        browsers.setdefault(threading.current_thread().name, set()).add(page.context.browser)
        return threading.current_thread().name

    consumer = queue.create_consumer(workers=2, worker_type="thread", periodic=False, check_worker_health=False)
    monkeypatch.setattr(consumer, "_set_signal_handlers", lambda: None)  # leave pytest's own
    consumer.start()
    try:
        results = [visit(f"{server}/pages/app.html") for _ in range(6)]
        names = [result.get(blocking=True, timeout=120) for result in results]
    finally:
        consumer.stop(graceful=True)
    assert len(names) == 6 and set(names) <= set(browsers)
    assert all(len(launched) == 1 for launched in browsers.values())  # one browser per worker
    if len(browsers) == 2:
        first, second = (next(iter(launched)) for launched in browsers.values())
        assert first is not second
    assert not any(b.is_connected() for launched in browsers.values() for b in launched)  # closed on stop
