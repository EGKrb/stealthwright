"""stealthwright.pyrate_limiter: PyrateLimiter, vendored, and the limiter of stealthwright.http's
rate_limit= (no browser here; the sessions themselves are in test_http.py)."""

import os
import sys
import time

import pytest

from stealthwright import pyrate_limiter
from stealthwright.pyrate_limiter import Duration, InMemoryBucket, Limiter, Rate


def test_vendored_library():
    """The package is PyrateLimiter's own, inside stealthwright: its modules use it, not a
    pyrate_limiter of site-packages, and its version is set without installed metadata."""
    from stealthwright.pyrate_limiter import limiter_factory

    assert pyrate_limiter.__version__ == "4.6.0.post6.dev0+8caa30d"
    assert os.path.dirname(pyrate_limiter.__file__).endswith(os.path.join("stealthwright", "pyrate_limiter"))
    assert os.path.exists(os.path.join(os.path.dirname(pyrate_limiter.__file__), "LICENSE"))
    assert limiter_factory.Limiter is Limiter and limiter_factory.InMemoryBucket is InMemoryBucket
    assert "pyrate_limiter" not in sys.modules
    with Limiter(Rate(2, Duration.SECOND)) as limiter:
        assert [limiter.try_acquire("x", blocking=False) for _ in range(3)] == [True, True, False]


def test_extras_import_the_vendored_limiter():
    pytest.importorskip("requests")
    from stealthwright.pyrate_limiter.extras import requests_limiter

    assert requests_limiter.Limiter is Limiter


def test_one_bucket_per_host():
    pytest.importorskip("curl_cffi")
    from stealthwright import http as swhttp

    limiter, owned = swhttp._rate_limiter(Rate(2, Duration.SECOND))
    try:
        assert owned
        for host in ("a.test", "b.test"):
            assert [limiter.try_acquire(host, blocking=False) for _ in range(3)] == [True, True, False]
        started = time.monotonic()
        assert limiter.try_acquire("a.test")  # waits for its turn
        assert 0.5 < time.monotonic() - started < 2
        assert len(limiter.bucket_factory.buckets) == 2
    finally:
        limiter.close()
    with Limiter([Rate(1, Duration.SECOND), Rate(10, Duration.MINUTE)]) as own:
        assert swhttp._rate_limiter(own) == (own, False)
    limiter, _ = swhttp._rate_limiter([Rate(1, Duration.SECOND), Rate(10, Duration.MINUTE)])
    limiter.close()
    assert swhttp._rate_limiter(None) == (None, False)
    for wrong in ([], ["5/s"], 5):
        with pytest.raises(TypeError):
            swhttp._rate_limiter(wrong)
    assert swhttp._rate_key("https://Example.COM:8443/x?y") == "example.com"
