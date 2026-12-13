"""Browser jobs for APScheduler 4 (stealthwright.apscheduler, vendored; the apscheduler extra):
a job executor whose threads each keep their own browser, each job getting a new page in a new
context.

    from stealthwright.apscheduler import Scheduler
    from stealthwright.apscheduler.triggers.interval import IntervalTrigger
    from stealthwright.schedules import BrowserJobExecutor

    def title(page, url):                      # a module-level function, as APScheduler wants
        page.goto(url)
        return page.title()

    with Scheduler() as scheduler:
        scheduler.job_executors["browser"] = BrowserJobExecutor(launch={"channel": "chrome"}, workers=2)
        scheduler.add_schedule(title, IntervalTrigger(minutes=5), args=["https://example.com/"],
                               job_executor="browser")
        scheduler.run_until_stopped()

The Sync API is bound to its thread, so is a browser: APScheduler's thread pool lets its idle
threads go, which would strand their browsers, so the executor has threads of its own. They live
as long as the scheduler, launch their browser at their first job, and close it when the scheduler
stops.
"""

import concurrent.futures
import contextvars
import queue
import threading
from contextlib import AsyncExitStack
from typing import Any, Callable, Dict, List, Optional

try:
    from anyio import CancelScope, to_thread

    from .apscheduler.abc import JobExecutor
except ImportError as error:  # pragma: no cover
    raise ImportError("stealthwright.schedules needs APScheduler's dependencies: pip install stealthwright[apscheduler]") from error

from . import tasks

__all__ = ["BrowserJobExecutor"]


class BrowserJobExecutor(JobExecutor):
    """Runs a job's function with a new page, before the job's arguments: in a new context
    (new_context) of the browser of one of its worker threads (browser_type, launched with launch),
    closed after the job. workers: how many jobs run at once (one browser each)."""

    def __init__(self, *, browser_type: str = "chromium", launch: Optional[Dict[str, Any]] = None,
                 new_context: Optional[Dict[str, Any]] = None, workers: int = 1):
        if workers < 1:
            raise ValueError("workers must be at least 1")
        self.browser_type = browser_type
        self.launch = dict(launch or {})
        self.new_context = dict(new_context or {})
        self.workers = workers
        self._queue: "queue.Queue[Any]" = queue.Queue()
        self._threads: List[threading.Thread] = []

    async def start(self, exit_stack: AsyncExitStack) -> None:
        self._queue = queue.Queue()
        self._threads = [threading.Thread(target=self._work, name=f"stealthwright-browser-job-{index}", daemon=True)
                         for index in range(self.workers)]
        for thread in self._threads:
            thread.start()
        exit_stack.push_async_callback(self._stop)

    async def run_job(self, func: Callable[..., Any], job: Any) -> Any:
        future: "concurrent.futures.Future[Any]" = concurrent.futures.Future()
        # The job's context (current_job...) goes with it, as anyio's threads take it.
        self._queue.put((contextvars.copy_context(), func, job, future))
        try:
            return await to_thread.run_sync(future.result, abandon_on_cancel=True)
        except BaseException:
            future.cancel()  # not started yet: it never will
            raise

    async def _stop(self) -> None:
        for _ in self._threads:
            self._queue.put(None)
        threads, self._threads = self._threads, []
        # Shielded: a scheduler left by its context manager is stopped by cancellation, and its
        # browsers must still be closed before it returns.
        with CancelScope(shield=True):
            await to_thread.run_sync(lambda: [thread.join() for thread in threads])

    def _work(self) -> None:
        try:
            while True:
                item = self._queue.get()
                if item is None:
                    return
                context, func, job, future = item
                if not future.set_running_or_notify_cancel():
                    continue
                try:
                    result = context.run(self._run, func, job)
                except BaseException as error:  # noqa: BLE001  (given to the job)
                    future.set_exception(error)
                else:
                    future.set_result(result)
        finally:
            tasks.close()

    def _run(self, func: Callable[..., Any], job: Any) -> Any:
        context = tasks.browser(self.browser_type, **self.launch).new_context(**self.new_context)
        try:
            return func(context.new_page(), *job.args, **job.kwargs)
        finally:
            context.close()
