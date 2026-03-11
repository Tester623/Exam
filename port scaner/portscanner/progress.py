from __future__ import annotations

import sys
import time


class ProgressPrinter:
    def __init__(self, total: int, *, enabled: bool = True) -> None:
        self.total = max(total, 1)
        self.enabled = enabled
        self.done = 0
        self.started = time.perf_counter()

    def advance(self, label: str = "") -> None:
        self.done += 1
        if not self.enabled:
            return

        elapsed = time.perf_counter() - self.started
        percent = (self.done / self.total) * 100
        rate = self.done / elapsed if elapsed > 0 else 0.0
        eta = (self.total - self.done) / rate if rate > 0 else 0.0

        suffix = f" | {label}" if label else ""
        message = (
            f"\r[progress] {self.done}/{self.total} ({percent:5.1f}%) "
            f"elapsed={elapsed:6.2f}s eta={eta:6.2f}s{suffix}"
        )
        print(message, end="", file=sys.stderr, flush=True)

    def finish(self) -> None:
        if self.enabled:
            print(file=sys.stderr)
