"""
Global request rate limiter.
"""

import time
import threading

class RateLimiter:

    def __init__(self, delay=1.0):
        self.delay = delay
        self.lock = threading.Lock()
        self.last_request = 0.0

    def wait(self):
        with self.lock:
            current_time = time.monotonic()
            elapsed = current_time - self.last_request
            remaining = self.delay - elapsed

            if remaining > 0:
                time.sleep(remaining)

            self.last_request = time.monotonic()