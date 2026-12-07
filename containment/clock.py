"""A controllable clock so tests and experiments are deterministic."""
import time


class Clock:
    def __init__(self, start: float | None = None):
        self._t = start
    def now(self) -> float:
        return time.time() if self._t is None else self._t
    def advance(self, seconds: float) -> None:
        if self._t is None:
            self._t = time.time()
        self._t += seconds
    def monotonic_ns(self) -> int:
        return time.perf_counter_ns()
