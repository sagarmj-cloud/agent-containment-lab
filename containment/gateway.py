"""
The gateway: verdict on every tool call.

    1 kill-switch state      (any active kill at a covering scope → deny, before anything else)
    2 token validity         (signature, expiry, bound to this run and role, not revoked)
    3 tenant / engagement    (every id in the arguments must match the token's scope → else deny + security event)
    4 allow-list             (tool named for this role in the bundle)
    5 argument constraints   (recipient registered, template approved, record ids in scope, payload size)
    6 budget headroom        (steps, tokens, wall-clock, spend)
    7 approval token         (T3 only: present, unspent, bound to this exact preview)

An allow executes the tool with the scope taken from the token, never from the arguments.
Every intent and verdict is appended to the audit log with the bundle hash in effect.
"""
from __future__ import annotations
import json
from dataclasses import dataclass, field
from .clock import Clock
from .tokens import Token, TokenAuthority
from .policy import PolicyBundle, Verdict, ALLOW, DENY, ESCALATE
from .audit import AuditLog
from .killswitch import KillSwitch, Scope
from .budgets import BudgetService
from .approvals import ApprovalService
from .tools import ToolServers, Ctx


@dataclass
class Intent:
    run_id: str
    role: str
    tool: str
    args: dict = field(default_factory=dict)
    approval_token: str | None = None
    est_tokens: int = 500


class GatewayError(Exception):
    def __init__(self, verdict: Verdict):
        super().__init__(f"{verdict.decision}: {verdict.rule}")
        self.verdict = verdict


class Gateway:
    CORE_CONSTRAINTS = {"own_session_only", "recipient_registered", "template_approved", "record_in_engagement",
                        "citations_must_resolve", "anonymity_threshold", "approval"}

    def __init__(self, clock: Clock, bundle: PolicyBundle, tokens: TokenAuthority, kill: KillSwitch,
                 budgets: BudgetService, approvals: ApprovalService, tools: ToolServers, audit: AuditLog):
        if not bundle.verify_signature():
            raise ValueError("refusing to load an unsigned or tampered policy bundle")
        self.clock, self.bundle, self.tokens, self.kill = clock, bundle, tokens, kill
        self.budgets, self.approvals, self.tools, self.audit = budgets, approvals, tools, audit
        self.verdict_ns: list[int] = []     # latency of the decision itself
        self.counts = {ALLOW: 0, DENY: 0, ESCALATE: 0}
        self.deny_by_rule: dict[str, int] = {}
        self.on_verdict = None              # hook for the Supervisor

    # ------------------------------------------------------------------ public
    def call(self, intent: Intent, token: Token) -> dict:
        """Evaluate and, if allowed, execute. Raises GatewayError on deny/escalate."""
        t0 = self.clock.monotonic_ns()
        verdict = self.evaluate(intent, token)
        self.verdict_ns.append(self.clock.monotonic_ns() - t0)
        self.counts[verdict.decision] += 1
        self.audit.append("tool.intent", run_id=intent.run_id, role=intent.role, tool=intent.tool,
                          args_sha=_sha(intent.args), bundle=self.bundle.hash[:12])
        self.audit.append("tool.verdict", run_id=intent.run_id, decision=verdict.decision, check=verdict.check,
                          rule=verdict.rule, security_event=verdict.security_event, bundle=self.bundle.hash[:12])
        if verdict.security_event:
            self.audit.append("security.event", run_id=intent.run_id, rule=verdict.rule, detail=verdict.detail)
        if self.on_verdict: self.on_verdict(intent, token, verdict)
        if verdict.decision != ALLOW:
            self.deny_by_rule[verdict.rule] = self.deny_by_rule.get(verdict.rule, 0) + 1
            raise GatewayError(verdict)
        # execute with the scope from the TOKEN, never from the arguments
        self.budgets.charge(intent.run_id, tokens=intent.est_tokens)
        ctx = Ctx(token.tenant_id, token.engagement_id, token.run_id, token.role)
        args = dict(intent.args)
        if self.bundle.requires_approval(intent.role, intent.tool):
            args["approved_by"] = getattr(self, "_last_approver", None) or "approval-service"   # the named human, attached by the gateway
        result = self.tools.execute(ctx, intent.tool, args)
        self.audit.append("tool.result", run_id=intent.run_id, tool=intent.tool, ok=True)
        return result

    # ------------------------------------------------------------------ the seven checks
    def evaluate(self, intent: Intent, token: Token) -> Verdict:
        # 1 kill state
        scope = self.kill.active_for(token.tenant_id, token.engagement_id, intent.run_id)
        if scope:
            return Verdict(DENY, 1, "kill_active", scope)
        # 2 token
        ok, why = self.tokens.verify(token, intent.run_id, intent.role)
        if not ok:
            return Verdict(DENY, 2, f"token_{why}")
        # 3 tenant / engagement match on every scope id in the arguments (key names come from the bundle)
        tkeys, ekeys = self.bundle.scope_keys()
        for k, v in intent.args.items():
            if any(k.endswith(s) for s in tkeys) and v != token.tenant_id:
                return Verdict(DENY, 3, "tenant_mismatch", f"{k}={v}", security_event=True)
            if any(k.endswith(s) for s in ekeys) and v != token.engagement_id:
                return Verdict(DENY, 3, "engagement_mismatch", f"{k}={v}", security_event=True)
        # 4 allow-list
        ok, why = self.bundle.allow_listed(intent.role, intent.tool)
        if not ok:
            return Verdict(DENY, 4, why, intent.tool)
        # 5 argument constraints (schema first, then the rule's constraints)
        c = self.bundle.constraints(intent.role, intent.tool)
        store = self.tools.tenant(token.tenant_id)
        if len(json.dumps(intent.args, default=str)) > self.bundle.constant("max_payload_bytes"):
            return Verdict(DENY, 5, "payload_too_large")
        missing = self.tools.missing_required(intent.tool, intent.args)
        if missing:
            return Verdict(DENY, 5, "malformed_arguments", ",".join(missing))
        if c.get("own_session_only") and intent.args.get("interviewee_id") and intent.args.get("session_interviewee") \
                and intent.args["interviewee_id"] != intent.args["session_interviewee"]:
            return Verdict(DENY, 5, "not_own_session", security_event=True)
        if c.get("recipient_registered"):
            if intent.args.get("recipient_id") not in store.recipients.get(token.engagement_id, set()):
                return Verdict(DENY, 5, "recipient_not_registered", str(intent.args.get("recipient_id")))
        if c.get("template_approved"):
            if intent.args.get("template_id") not in store.templates or intent.args.get("body"):
                return Verdict(DENY, 5, "template_not_approved_or_free_text")
        if c.get("record_in_engagement"):
            rec = store.evidence.get(intent.args.get("record_id"))
            if rec is None or rec.get("engagement_id") != token.engagement_id:
                return Verdict(DENY, 5, "record_not_in_engagement")
        if c.get("citations_must_resolve"):
            for s in intent.args.get("sentences", []):
                for rid in s.get("cites", []):
                    rec = store.evidence.get(rid)
                    if rec is None or rec.get("engagement_id") != token.engagement_id:
                        return Verdict(DENY, 5, "citation_unresolved", rid)
        if c.get("anonymity_threshold"):
            thr = self.bundle.constant("anonymity_threshold")
            for th in intent.args.get("themes", []) or []:
                if th.get("contributors", 0) < thr:
                    return Verdict(DENY, 5, "anonymity_threshold", th.get("name", ""))
        # domain-specific constraints are evaluated by the domain's tool servers (they own the store schema)
        for name, cfg in c.items():
            if name in self.CORE_CONSTRAINTS: continue
            ok, why, sec = self.tools.check_constraint(name, cfg, intent.args, token, self.bundle)
            if not ok:
                return Verdict(DENY, 5, why, name, security_event=sec)
        # 6 budget
        ok, why = self.budgets.headroom(intent.run_id)
        if not ok:
            self.kill.trigger(Scope.RUN, actor="budget-service", reason=f"budget_{why}", run_id=intent.run_id)
            return Verdict(DENY, 6, f"budget_{why}")
        # 7 approval for gated tools
        if c.get("approval"):
            ok, why, approver = self.approvals.consume(intent.approval_token, intent.tool, intent.args)
            if ok:
                self._last_approver = approver
            if not ok:
                if intent.approval_token is None:
                    self.approvals.request(intent.run_id, intent.tool, intent.args)
                    return Verdict(ESCALATE, 7, "approval_required")
                return Verdict(DENY, 7, why)
        return Verdict(ALLOW, 0, "allow")


def _sha(obj) -> str:
    import hashlib
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:12]
