"""stealthwright.apscheduler: APScheduler 3, vendored, and stealthwright.schedules: browser jobs."""

import os
import sys
import threading
import time

import pytest

from conftest import CHANNEL, HEADLESS

pytest.importorskip("tzlocal")

from stealthwright import apscheduler  # noqa: E402
from stealthwright.apscheduler.events import EVENT_JOB_ERROR, EVENT_JOB_EXECUTED  # noqa: E402
from stealthwright.apscheduler.schedulers.background import BackgroundScheduler  # noqa: E402
from stealthwright.schedules import BrowserJobExecutor, browser_job  # noqa: E402

LAUNCH = {"channel": CHANNEL, "headless": HEADLESS}


@browser_job
def visit(page, url, seen, wait=0.0):
    page.goto(url)
    time.sleep(wait)
    seen.append((threading.current_thread().name, page.context.browser, page.context))
    return page.title() + "|" + page.evaluate("navigator.language")


@browser_job
def fail(page):
    raise ValueError("from the job")


def running(executor):
    """A background scheduler with the executor, and the events of its jobs by job id."""
    # The jobs that wait for a worker (its browser launching) would miss the default 1 s grace time.
    scheduler = BackgroundScheduler(executors={"browser": executor}, job_defaults={"misfire_grace_time": 60})
    events = {}
    done = threading.Condition()

    def listen(event):
        with done:
            events[event.job_id] = event
            done.notify_all()

    scheduler.add_listener(listen, EVENT_JOB_EXECUTED | EVENT_JOB_ERROR)

    def wait_for(count, timeout=120):
        with done:
            assert done.wait_for(lambda: len(events) >= count, timeout)

    return scheduler, events, wait_for


def test_vendored_library():
    """The package is APScheduler's own, inside stealthwright: its modules use it, not an
    apscheduler of site-packages, its version is set, and its plugin aliases name the copy."""
    from stealthwright.apscheduler.executors.pool import ThreadPoolExecutor
    from stealthwright.apscheduler.jobstores.memory import MemoryJobStore
    from stealthwright.apscheduler.schedulers.base import BaseScheduler
    from stealthwright.apscheduler.triggers.cron import CronTrigger
    from stealthwright.apscheduler.triggers.interval import IntervalTrigger

    root = os.path.dirname(apscheduler.__file__)
    assert apscheduler.__version__ == "3.11.3" and apscheduler.version_info == (3, 11, 3)
    assert root.endswith(os.path.join("stealthwright", "apscheduler"))
    assert os.path.exists(os.path.join(root, "LICENSE"))
    assert "apscheduler" not in sys.modules
    plugins = BaseScheduler._trigger_plugins
    assert set(plugins) == {"calendarinterval", "date", "interval", "cron", "and", "or"}
    assert plugins["interval"].load() is IntervalTrigger and plugins["cron"].load() is CronTrigger
    assert BaseScheduler._executor_plugins["threadpool"].load() is ThreadPoolExecutor
    assert BaseScheduler._jobstore_plugins["memory"].load() is MemoryJobStore
    assert set(BaseScheduler._executor_plugins) >= {"debug", "processpool", "asyncio", "gevent", "tornado", "twisted"}
    assert set(BaseScheduler._jobstore_plugins) >= {"sqlalchemy", "mongodb", "rethinkdb", "redis", "zookeeper", "etcd"}

    scheduler = BackgroundScheduler()
    scheduler.start()
    try:
        job = scheduler.add_job(len, "interval", seconds=60, args=["abc"])  # aliases, as in the docs
        assert isinstance(job.trigger, IntervalTrigger)
        assert isinstance(scheduler.add_job(len, "cron", minute="*/5", args=["x"]).trigger, CronTrigger)
    finally:
        scheduler.shutdown()


def test_browser_jobs(server):
    """Jobs on two worker threads: a new context each, one browser per thread, errors given to the
    scheduler, and the browsers closed when it shuts down."""
    url = f"{server}/pages/app.html"
    seen = []
    executor = BrowserJobExecutor(launch=LAUNCH, new_context={"locale": "de-DE"}, workers=2)
    scheduler, events, wait_for = running(executor)
    scheduler.start()
    try:
        jobs = [scheduler.add_job(visit, args=[url, seen], kwargs={"wait": 0.5}, executor="browser") for _ in range(4)]
        failed = scheduler.add_job(fail, executor="browser")
        wait_for(5)
    finally:
        scheduler.shutdown(wait=True)
    assert all(events[job.id].code == EVENT_JOB_EXECUTED and events[job.id].retval.endswith("|de-DE") for job in jobs)
    assert events[failed.id].code == EVENT_JOB_ERROR and isinstance(events[failed.id].exception, ValueError)
    by_thread = {}
    for name, browser, _ in seen:
        by_thread.setdefault(name, set()).add(browser)
    assert set(by_thread) == {"stealthwright-browser-job-0", "stealthwright-browser-job-1"}  # two at once
    assert all(len(browsers) == 1 for browsers in by_thread.values())
    assert len({context for _, _, context in seen}) == 4
    assert not any(browser.is_connected() for browsers in by_thread.values() for browser in browsers)


def test_browser_schedule(server):
    seen = []
    scheduler, events, _ = running(BrowserJobExecutor(launch=LAUNCH))
    scheduler.add_job(visit, "interval", seconds=0.5, args=[f"{server}/pages/app.html", seen], executor="browser")
    scheduler.start()
    try:
        deadline = time.monotonic() + 60
        while len(seen) < 3 and time.monotonic() < deadline:
            time.sleep(0.1)
    finally:
        scheduler.shutdown(wait=True)
    assert len(seen) >= 3 and len({browser for _, browser, _ in seen}) == 1


def test_workers_must_be_positive():
    with pytest.raises(ValueError):
        BrowserJobExecutor(workers=0)


def test_browser_job_signature():
    """APScheduler checks the arguments without the page; the function itself is unchanged."""
    import inspect

    from stealthwright.apscheduler.util import check_callable_args

    def job(page, url, *, retries=1):
        return page, url, retries

    assert browser_job(job) is job and job("p", "u") == ("p", "u", 1)
    assert list(inspect.signature(job).parameters) == ["url", "retries"]
    check_callable_args(job, ["https://example.com/"], {})
    with pytest.raises(ValueError):
        check_callable_args(job, [], {})
    for wrong in (lambda: None, lambda *, page: None):
        with pytest.raises(TypeError):
            browser_job(wrong)
