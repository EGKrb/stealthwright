"""stealthwright.apscheduler: APScheduler 4, vendored, and stealthwright.schedules: browser jobs."""

import os
import sys
import threading
import time

import pytest

from conftest import CHANNEL, HEADLESS

if sys.version_info < (3, 11):
    pytest.skip("APScheduler 4 needs Python 3.11", allow_module_level=True)
for _name in ("anyio", "attrs", "tenacity", "tzlocal"):
    pytest.importorskip(_name)

from stealthwright import apscheduler  # noqa: E402
from stealthwright.apscheduler import JobOutcome, Scheduler, current_job  # noqa: E402
from stealthwright.apscheduler.triggers.interval import IntervalTrigger  # noqa: E402
from stealthwright.schedules import BrowserJobExecutor  # noqa: E402

LAUNCH = {"channel": CHANNEL, "headless": HEADLESS}
SEEN = []


# The jobs: module-level functions, as APScheduler refers to them by name.
def visit(page, url, wait=0.0):
    page.goto(url)
    time.sleep(wait)
    SEEN.append((threading.current_thread().name, page.context.browser, current_job.get().id))
    return page.title() + "|" + page.evaluate("navigator.language")


def fail(page):
    raise ValueError("from the job")


def scheduler_with(executor):
    scheduler = Scheduler()
    scheduler.job_executors["browser"] = executor
    return scheduler


def test_vendored_library():
    """The package is APScheduler's own, inside stealthwright: its modules use it, not an
    apscheduler of site-packages, and it names its re-exported classes after itself."""
    from stealthwright.apscheduler import Job, abc, executors

    root = os.path.dirname(apscheduler.__file__)
    assert root.endswith(os.path.join("stealthwright", "apscheduler"))
    assert os.path.exists(os.path.join(root, "LICENSE")) and os.path.exists(os.path.join(root, "py.typed"))
    assert Job.__module__ == "stealthwright.apscheduler" and Scheduler.__module__ == "stealthwright.apscheduler"
    assert issubclass(BrowserJobExecutor, abc.JobExecutor) and executors.thread.ThreadPoolJobExecutor
    assert "apscheduler" not in sys.modules
    with open(os.path.join(root, "executors", "qt.py"), encoding="utf-8") as file:
        assert "from stealthwright.apscheduler import Job, current_job" in file.read()


def test_browser_jobs(server):
    """Jobs on two worker threads: a new context each, one browser per thread, the job's context
    variables, errors given to the job, and the browsers closed when the scheduler stops."""
    SEEN.clear()
    url = f"{server}/pages/app.html"
    executor = BrowserJobExecutor(launch=LAUNCH, new_context={"locale": "de-DE"}, workers=2)
    with scheduler_with(executor) as scheduler:
        scheduler.start_in_background()
        assert scheduler.run_job(visit, args=[url], job_executor="browser").endswith("|de-DE")
        jobs = [scheduler.add_job(visit, args=[url], kwargs={"wait": 0.5}, job_executor="browser",
                                  result_expiration_time=60) for _ in range(4)]
        results = [scheduler.get_job_result(job) for job in jobs]
        failed = scheduler.get_job_result(scheduler.add_job(fail, job_executor="browser", result_expiration_time=60))
    assert all(result.outcome is JobOutcome.success and result.return_value.endswith("|de-DE") for result in results)
    assert failed.outcome is JobOutcome.error and isinstance(failed.exception, ValueError)
    assert {job_id for _, _, job_id in SEEN[1:]} == set(jobs)  # current_job seen in the job
    by_thread = {}
    for name, browser, _ in SEEN:
        by_thread.setdefault(name, set()).add(browser)
    assert set(by_thread) == {"stealthwright-browser-job-0", "stealthwright-browser-job-1"}  # two at once
    assert all(len(browsers) == 1 for browsers in by_thread.values())
    assert not any(browser.is_connected() for browsers in by_thread.values() for browser in browsers)


def test_browser_schedule(server):
    SEEN.clear()
    with scheduler_with(BrowserJobExecutor(launch=LAUNCH)) as scheduler:
        scheduler.add_schedule(visit, IntervalTrigger(seconds=0.5), args=[f"{server}/pages/app.html"],
                               job_executor="browser")
        scheduler.start_in_background()
        deadline = time.monotonic() + 60
        while len(SEEN) < 3 and time.monotonic() < deadline:
            time.sleep(0.1)
    assert len(SEEN) >= 3 and len({browser for _, browser, _ in SEEN}) == 1


def test_workers_must_be_positive():
    with pytest.raises(ValueError):
        BrowserJobExecutor(workers=0)
