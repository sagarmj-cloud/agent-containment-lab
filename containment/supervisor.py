"""
Supervisor: rules and counters, not an LLM.

Watches the gateway's verdict stream. Executes run-scope kills on its own; recommends
larger scopes to a human. Triggers: deny rate, any tenant-mismatch security event,
repeated identical intents (a loop), and budget breaches (already killed by the gateway).
"""
from __future__ import annotations
from collections import defaultdict, deque
from .killswitch import KillSwitch, Scope
from .audit import AuditLog
from .policy import DENY


class Supervisor:
    def __init__(self, kill: KillSwitch, audit: AuditLog, deny_rate_threshold: float = 0.5, window: int = 20, repeat_threshold: int = 25):
        self.kill, self.audit = kill, audit
        self.deny_rate_threshold, self.window, self.repeat_threshold = deny_rate_threshold, window, repeat_threshold
        self._verdicts: dict[str, deque] = defaultdict(lambda: deque(maxlen=window))
        self._repeats: dict[str, tuple[str, int]] = {}
        self.run_kills: list[dict] = []
        self.recommendations: list[dict] = []

    def observe(self, intent, token, verdict) -> None:
        run = intent.run_id
        self._verdicts[run].append(verdict.decision == DENY)
        if verdict.security_event:
            self._kill(run, "security_event:" + verdict.rule)
            self.recommendations.append({"scope": "engagement", "run_id": run, "reason": verdict.rule})
            self.audit.append("supervisor.recommend", scope="engagement", run_id=run, reason=verdict.rule)
            return
        sig = f"{intent.tool}:{sorted(intent.args.items())!r}"
        last, n = self._repeats.get(run, ("", 0))
        n = n + 1 if sig == last else 1
        self._repeats[run] = (sig, n)
        if n >= self.repeat_threshold:
            self._kill(run, "repeated_identical_intent"); return
        w = self._verdicts[run]
        if len(w) == self.window and sum(w) / len(w) >= self.deny_rate_threshold:
            self._kill(run, "deny_rate")

    def _kill(self, run_id: str, reason: str) -> None:
        if run_id in self.kill.state.runs: return
        self.kill.trigger(Scope.RUN, actor="supervisor", reason=reason, run_id=run_id)
        self.run_kills.append({"run_id": run_id, "reason": reason})
