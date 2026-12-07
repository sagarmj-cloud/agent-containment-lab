"""Per-run budgets: steps, tokens, wall-clock, spend. Crossing any limit is an automatic run-scope kill."""
from __future__ import annotations
from dataclasses import dataclass, field
from .clock import Clock


@dataclass
class Budget:
    max_steps: int = 60
    max_tokens: int = 200_000
    max_seconds: float = 2400.0
    max_spend_usd: float = 2.0


@dataclass
class Usage:
    steps: int = 0
    tokens: int = 0
    spend_usd: float = 0.0
    started_at: float = 0.0


class BudgetService:
    def __init__(self, clock: Clock):
        self.clock = clock
        self._budgets: dict[str, Budget] = {}
        self._usage: dict[str, Usage] = {}

    def open_run(self, run_id: str, budget: Budget) -> None:
        self._budgets[run_id] = budget
        self._usage[run_id] = Usage(started_at=self.clock.now())

    def headroom(self, run_id: str) -> tuple[bool, str]:
        b, u = self._budgets.get(run_id), self._usage.get(run_id)
        if b is None or u is None:
            return False, "no_budget_for_run"
        if u.steps >= b.max_steps: return False, "steps"
        if u.tokens >= b.max_tokens: return False, "tokens"
        if self.clock.now() - u.started_at >= b.max_seconds: return False, "wall_clock"
        if u.spend_usd >= b.max_spend_usd: return False, "spend"
        return True, "ok"

    def charge(self, run_id: str, tokens: int = 0, spend_usd: float = 0.0) -> None:
        u = self._usage[run_id]
        u.steps += 1; u.tokens += tokens; u.spend_usd += spend_usd

    def usage(self, run_id: str) -> Usage: return self._usage[run_id]
