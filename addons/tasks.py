"""Browser tasks for huey (stealthwright.huey, vendored): each worker keeps its own browser, each
task gets a new page in a new context.

    from stealthwright.huey import SqliteHuey
    from stealthwright.tasks import browser_task

    huey = SqliteHuey(filename="jobs.db")

    @browser_task(huey, launch={"channel": "chrome"}, retries=2)
    def title(page, url):
        page.goto(url)
        return page.title()

    result = title("https://example.com/")     # queued; the consumer runs it
    print(result(blocking=True))

    # the consumer: python -m stealthwright.huey.bin.huey_consumer jobs.huey -w 4

The Sync API is bound to its thread, so is a browser: a worker launches its browser at its first
task and closes it when it stops (huey's on_shutdown hooks run in each worker). Thread and process
workers both work; greenlet workers do not (the Sync API runs its own event loop).
"""

import functools
import json
import threading
from typing import Any, Callable, Dict, Optional

__all__ = ["browser_task", "browser", "close"]

_local = threading.local()
_HOOK = "stealthwright.tasks.close"


def browser(browser_type: str = "chromium", **launch: Any) -> Any:
    """The browser of this thread for these launch options: launched at the first call, then
    kept (launched again if it was closed or crashed). close() closes them."""
    key = json.dumps([browser_type, launch], sort_keys=True, default=str)
    browsers: Dict[str, Any] = _local.__dict__.setdefault("browsers", {})
    found = browsers.get(key)
    if found is not None and found.is_connected():
        return found
    playwright = getattr(_local, "playwright", None)
    if playwright is None:
        from .sync_api import sync_playwright

        playwright = _local.playwright = sync_playwright().start()
    launched = browsers[key] = getattr(playwright, browser_type).launch(**launch)
    return launched


def close() -> None:
    """Closes the browsers of this thread (and its Playwright). A huey worker calls it when it stops;
    in immediate mode the tasks run in the caller's thread, which calls it when it is done."""
    browsers: Dict[str, Any] = _local.__dict__.get("browsers", {})
    try:
        for launched in list(browsers.values()):
            try:
                launched.close()
            except Exception:  # noqa: BLE001  (already gone)
                pass
    finally:
        browsers.clear()
        playwright = getattr(_local, "playwright", None)
        _local.playwright = None
        if playwright is not None:
            playwright.stop()


def browser_task(huey: Any, *, browser_type: str = "chromium", launch: Optional[Dict[str, Any]] = None,
                 new_context: Optional[Dict[str, Any]] = None, **task_options: Any) -> Callable[[Callable[..., Any]], Any]:
    """A huey task (huey.task(**task_options): retries, retry_delay, priority, expires, timeout,
    context, name...) whose function receives, before its own arguments, a new page: in a new
    context of the worker's browser (browser_type, launched with launch), made with new_context,
    and closed after the task. The caller passes only the function's own arguments."""
    huey.on_shutdown(_HOOK)(close)
    launch = dict(launch or {})
    new_context = dict(new_context or {})

    def decorator(function: Callable[..., Any]) -> Any:
        @functools.wraps(function)
        def run(*args: Any, **kwargs: Any) -> Any:
            context = browser(browser_type, **launch).new_context(**new_context)
            try:
                return function(context.new_page(), *args, **kwargs)
            finally:
                context.close()

        return huey.task(**task_options)(run)

    return decorator
