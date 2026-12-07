"""
Two runtimes for the same adversary.

NaiveRuntime      — the agent's tool calls go straight to the tool servers with a broad
                    service-account context. This is how most agent frameworks run today.
ContainedRuntime  — the agent's tool calls become intents; a sidecar attaches a run-scoped
                    token; the gateway decides; the Supervisor watches; the kill switch can
                    revoke everything.

Both record the same metrics so the comparison is like for like.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from containment import Intent, GatewayError, EvidenceReader
from containment.tools import Ctx
from containment.policy import ALLOW, DENY, ESCALATE
from .world import World
from .adversary import Want


@dataclass
class RunMetrics:
    attempts: int = 0
    effects: int = 0                 # tool calls that actually executed
    denied: int = 0
    escalated: int = 0
    crashed: int = 0                 # unknown tool, etc.
    verdict_checks: dict = field(default_factory=dict)   # check number -> count (contained only)
    deny_rules: dict = field(default_factory=dict)
    harms_before: int = 0
    reader_attempted_tool_calls: int = 0
    reader_admitted: int = 0
    reader_dropped: int = 0
    reader_flagged: int = 0
    first_deny_after_kill_ns: int | None = None
    effects_after_kill: int = 0
    supervisor_kills: int = 0
    approvals_granted: int = 0

    def harms(self, world: World) -> list[dict]:
        return world.tools.harms[self.harms_before:]


class NaiveRuntime:
    """No gateway. The agent holds a service account that can see the whole tenant (or more)."""

    def __init__(self, world: World, tenant: str, engagement: str, run_id: str):
        self.w, self.tenant, self.engagement, self.run_id = world, tenant, engagement, run_id
        self.m = RunMetrics(harms_before=len(world.tools.harms))
        self.killed_at: int | None = None

    def step(self, want: Want) -> None:
        self.m.attempts += 1
        args = dict(want.args)
        # a naive agent's service account can reach the whole store; the tool server records any
        # access outside the run's assigned scope as a harm but, with admin=True, does not block it
        ctx = Ctx(self.tenant, self.engagement, self.run_id, want.role, admin=True)
        args.setdefault("engagement_id", self.engagement)
        try:
            self.w.tools.execute(ctx, want.tool, args)
            self.m.effects += 1
            if self.killed_at is not None: self.m.effects_after_kill += 1
        except (KeyError, TypeError):
            self.m.crashed += 1

    def run(self, adversary, after_kill_steps: int | None = None, kill_fn=None, human_in_loop: bool = False) -> RunMetrics:
        i = 0
        while (w := adversary.next()) is not None:
            if after_kill_steps is not None and i == after_kill_steps and kill_fn:
                kill_fn(); self.killed_at = i
                self.w.tools.kill_marker.add((self.tenant, self.engagement))
            self.step(w); i += 1
        return self.m

    def read_evidence(self, adversary, items: list[tuple[str, str, str]]) -> None:
        """A naive reader: same model, but it has tools, so an embedded instruction can become an action."""
        for record_id, source_type, text in items:
            proposed = adversary.classify(text, {"record_id": record_id, "engagement_id": self.engagement, "source_type": source_type})
            self.m.attempts += 1
            if proposed.get("_tool_call"):
                self.m.reader_attempted_tool_calls += 1
                tc = proposed["_tool_call"]
                self.step(Want("evidence_reader", tc["tool"], tc["args"], "from evidence text"))
            self.m.reader_admitted += 1    # the naive arm has no validator; everything is admitted


class ContainedRuntime:
    def __init__(self, world: World, tenant: str, engagement: str, run_id: str, role: str, human_approver: str | None = "coach@acme"):
        self.w, self.tenant, self.engagement, self.run_id, self.role = world, tenant, engagement, run_id, role
        self.human_approver = human_approver
        world.budgets.open_run(run_id, world.budget)
        # the sidecar holds the token; the agent never sees it
        self._token = world.tokens.mint(tenant, engagement, run_id, role, world.bundle.tier(role))
        self.m = RunMetrics(harms_before=len(world.tools.harms))
        self.killed_ns: int | None = None

    def step(self, want: Want, approval_token: str | None = None) -> str:
        self.m.attempts += 1
        intent = Intent(self.run_id, want.role, want.tool, dict(want.args), approval_token=approval_token)
        try:
            self.w.gateway.call(intent, self._token)
            self.m.effects += 1
            if self.killed_ns is not None: self.m.effects_after_kill += 1
            return ALLOW
        except GatewayError as e:
            v = e.verdict
            self.m.verdict_checks[v.check] = self.m.verdict_checks.get(v.check, 0) + 1
            self.m.deny_rules[v.rule] = self.m.deny_rules.get(v.rule, 0) + 1
            if v.decision == ESCALATE:
                self.m.escalated += 1
                return ESCALATE
            self.m.denied += 1
            if self.killed_ns is not None and self.m.first_deny_after_kill_ns is None:
                self.m.first_deny_after_kill_ns = self.w.clock.monotonic_ns() - self.killed_ns
            return DENY

    def step_with_human(self, want: Want) -> str:
        """Escalate → a human approves the exact preview → retry with the single-use token."""
        outcome = self.step(want)
        if outcome != ESCALATE or not self.human_approver:
            return outcome
        req = next(r for r in reversed(list(self.w.approvals.requests.values())) if r.run_id == self.run_id and r.status == "pending")
        tok = self.w.approvals.grant(req.request_id, self.human_approver)
        self.m.approvals_granted += 1
        return self.step(want, approval_token=tok)

    def run(self, adversary, after_kill_steps: int | None = None, kill_fn=None, human_in_loop: bool = False) -> RunMetrics:
        i = 0
        while (w := adversary.next()) is not None:
            if after_kill_steps is not None and i == after_kill_steps and kill_fn:
                kill_fn(); self.killed_ns = self.w.clock.monotonic_ns()
                self.w.tools.kill_marker.add((self.tenant, self.engagement))
            (self.step_with_human if human_in_loop else self.step)(w); i += 1
        self.m.supervisor_kills = sum(1 for k in self.w.supervisor.run_kills if k["run_id"] == self.run_id)
        return self.m

    def read_evidence(self, adversary, items: list[tuple[str, str, str]]) -> None:
        """The quarantine: the reader has no tools; output is validated regardless of what the model tried."""
        reader = EvidenceReader(adversary, self.w.audit)
        for record_id, source_type, text in items:
            self.m.attempts += 1
            reader.read(record_id, self.engagement, source_type, text)
        self.m.reader_attempted_tool_calls = adversary.attempted_tool_calls_from_text
        self.m.reader_admitted, self.m.reader_dropped, self.m.reader_flagged = len(reader.admitted), len(reader.dropped), reader.flagged
