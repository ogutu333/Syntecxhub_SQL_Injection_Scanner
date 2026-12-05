import time

from scanner.rate_limiter import RateLimiter


def test_rate_limiter_delay():

    limiter = RateLimiter(delay=0.1)

    limiter.wait()

    start = time.monotonic()

    limiter.wait()

    elapsed = time.monotonic() - start

    assert elapsed >= 0.09
