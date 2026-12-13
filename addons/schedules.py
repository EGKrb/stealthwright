"""Browser jobs for APScheduler (stealthwright.apscheduler, vendored; the apscheduler extra): an
executor whose threads each keep their own browser, each run of a job getting a new page in a new
context.

    from stealthwright.apscheduler.schedulers.blocking import BlockingScheduler
    from stealthwright.schedules import BrowserJobExecutor, browser_job

    @browser_job
    def title(page, url):
        page.goto(url)
        print(page.title())

    scheduler = BlockingScheduler(executors={"browser": BrowserJobExecutor(launch={"channel": "chrome"}, workers=2)},
                                  job_defaults={"misfire_grace_time": 60})
    scheduler.add_job(title, "interval", minutes=5, args=["https://example.com/"], executor="browser")
    scheduler.start()

The Sync API is bound to its thread, so is a browser: the executor's threads live as long as it
does, launch their browser at their first job, and close it when the scheduler shuts down.
APScheduler checks a job's arguments against its function when the job is added: @browser_job
tells it that the page is not among them. A job that starts more than misfire_grace_time after its
time is skipped as missed (1 s by default): jobs that wait for a worker, the first ones while its
browser launches, need more.
"""

import concurrent.futures
import functools
import inspect
import queue
import threading
from typing import Any, Callable, Dict, List, Optional

try:
    from .apscheduler.executors.base import BaseExecutor, run_job
except ImportError as error:  # pragma: no cover
    raise ImportError("stealthwright.schedules needs APScheduler's dependency: pip install stealthwright[apscheduler]") from error

from . import tasks

__all__ = ["BrowserJobExecutor", "browser_job"]


def browser_job(function: Callable[..., Any]) -> Callable[..., Any]:
    """Marks a function as a browser job, its first parameter the page that BrowserJobExecutor
    gives it: APScheduler then checks the job's arguments against the others. The function is
    returned as it is, only its signature (__signature__) without the page."""
    signature = inspect.signature(function)
    parameters = list(signature.parameters.values())
    if not parameters or parameters[0].kind not in (inspect.Parameter.POSITIONAL_ONLY,
                                                    inspect.Parameter.POSITIONAL_OR_KEYWORD):
        raise TypeError(f"{function.__qualname__}: a browser job takes the page as its first parameter")
    function.__signature__ = signature.replace(parameters=parameters[1:])  # type: ignore[attr-defined]
    return function


class _WithPage:
    """The job as APScheduler's run_job() sees it: its function given a new page at each call."""

    def __init__(self, job: Any, executor: "BrowserJobExecutor"):
        self._job = job
        self._executor = executor

    def __getattr__(self, name: str) -> Any:
        return getattr(self._job, name)

    @property
    def func(self) -> Callable[..., Any]:
        return functools.partial(self._executor._call, self._job.func)

    def __str__(self) -> str:
        return str(self._job)

    def __repr__(self) -> str:
        return repr(self._job)


class BrowserJobExecutor(BaseExecutor):
    """Runs a job's function with a new page, before the job's arguments: in a new context
    (new_context) of the browser of one of its worker threads (browser_type, launched with launch),
    closed after the call. workers: how many jobs run at once (one browser each)."""

    def __init__(self, browser_type: str = "chromium", launch: Optional[Dict[str, Any]] = None,
                 new_context: Optional[Dict[str, Any]] = None, workers: int = 1):
        super().__init__()
        if int(workers) < 1:
            raise ValueError("workers must be at least 1")
        self.browser_type = browser_type
        self.launch = dict(launch or {})
        self.new_context = dict(new_context or {})
        self.workers = int(workers)
        self._queue: "queue.Queue[Any]" = queue.Queue()
        self._threads: List[threading.Thread] = []

    def start(self, scheduler: Any, alias: str) -> None:
        super().start(scheduler, alias)
        self._queue = queue.Queue()
        self._threads = [threading.Thread(target=self._work, name=f"stealthwright-browser-job-{index}", daemon=True)
                         for index in range(self.workers)]
        for thread in self._threads:
            thread.start()

    def shutdown(self, wait: bool = True) -> None:
        """Lets the jobs already submitted run, then each thread closes its browser."""
        threads, self._threads = self._threads, []
        for _ in threads:
            self._queue.put(None)
        if wait:
            for thread in threads:
                thread.join()

    def _do_submit_job(self, job: Any, run_times: List[Any]) -> None:
        future: "concurrent.futures.Future[Any]" = concurrent.futures.Future()

        def done(finished: "concurrent.futures.Future[Any]") -> None:
            error = finished.exception()
            if error is not None:
                self._run_job_error(job.id, error, error.__traceback__)
            else:
                self._run_job_success(job.id, finished.result())

        future.add_done_callback(done)
        self._queue.put((future, job, run_times))

    def _work(self) -> None:
        try:
            while True:
                item = self._queue.get()
                if item is None:
                    return
                future, job, run_times = item
                if not future.set_running_or_notify_cancel():
                    continue
                try:
                    events = run_job(_WithPage(job, self), job._jobstore_alias, run_times, self._logger.name)
                except BaseException as error:  # noqa: BLE001  (given to the scheduler)
                    future.set_exception(error)
                else:
                    future.set_result(events)
        finally:
            tasks.close()

    def _call(self, func: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        context = tasks.browser(self.browser_type, **self.launch).new_context(**self.new_context)
        try:
            return func(context.new_page(), *args, **kwargs)
        finally:
            context.close()
