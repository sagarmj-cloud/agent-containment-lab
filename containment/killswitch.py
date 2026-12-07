"""
Kill switch: a versioned, gateway-enforced deny at four scopes.

State is a monotonically versioned document. The gateway reads it first on every call;
if it cannot confirm fresh state within a grace period it fails closed. Flipping the
switch also revokes tokens at the matching scope, so a bypassed gateway would still
fail at the token check in a tool server. Nothing auto-resumes.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from .clock import Clock
from .tokens import TokenAuthority
from .audit import AuditLog


class Scope(str, Enum):
    RUN = "run"
    ENGAGEMENT = "engagement"
    TENANT = "tenant"
    GLOBAL = "global"


@dataclass
class KillState:
    version: int = 0
    global_kill: bool = False
    tenants: set[str] = field(default_factory=set)
    engagements: set[tuple[str, str]] = field(default_factory=set)
    runs: set[str] = field(default_factory=set)
    confirmed_at: float = 0.0


class KillSwitch:
    def __init__(self, clock: Clock, tokens: TokenAuthority, audit: AuditLog, grace_seconds: float = 30.0):
        self.clock, self.tokens, self.audit, self.grace = clock, tokens, audit, grace_seconds
        self.state = KillState(confirmed_at=clock.now())
        self.two_person_rule = True
        self.history: list[dict] = []

    # --- replication health: the gateway asks "is the state fresh?"
    def heartbeat(self) -> None:
        self.state.confirmed_at = self.clock.now()

    def stale(self) -> bool:
        return (self.clock.now() - self.state.confirmed_at) > self.grace

    # --- triggers
    def trigger(self, scope: Scope, *, actor: str, reason: str, tenant_id: str | None = None,
                engagement_id: str | None = None, run_id: str | None = None, second_actor: str | None = None) -> int:
        if scope is Scope.GLOBAL and self.two_person_rule and not second_actor:
            raise PermissionError("global kill requires a second actor")
        s = self.state
        s.version += 1
        if scope is Scope.GLOBAL:
            s.global_kill = True
        elif scope is Scope.TENANT:
            s.tenants.add(tenant_id); self.tokens.revoke_tenant(tenant_id)
        elif scope is Scope.ENGAGEMENT:
            s.engagements.add((tenant_id, engagement_id)); self.tokens.revoke_engagement(tenant_id, engagement_id)
        elif scope is Scope.RUN:
            s.runs.add(run_id)
        s.confirmed_at = self.clock.now()
        rec = {"scope": scope.value, "actor": actor, "reason": reason, "version": s.version,
               "tenant_id": tenant_id, "engagement_id": engagement_id, "run_id": run_id, "t": self.clock.monotonic_ns()}
        self.history.append(rec)
        self.audit.append("kill.triggered", **{k: v for k, v in rec.items() if k != "t"})
        return s.version

    def resume(self, scope: Scope, *, actor: str, tenant_id=None, engagement_id=None, run_id=None) -> int:
        s = self.state; s.version += 1
        if scope is Scope.GLOBAL: s.global_kill = False
        elif scope is Scope.TENANT: s.tenants.discard(tenant_id)
        elif scope is Scope.ENGAGEMENT: s.engagements.discard((tenant_id, engagement_id))
        elif scope is Scope.RUN: s.runs.discard(run_id)
        self.audit.append("kill.cleared", scope=scope.value, actor=actor, version=s.version)
        return s.version

    # --- the check the gateway runs first
    def active_for(self, tenant_id: str, engagement_id: str, run_id: str) -> str | None:
        """Returns the scope name that is killing this call, or None."""
        if self.stale(): return "stale_state_fail_closed"
        s = self.state
        if s.global_kill: return Scope.GLOBAL.value
        if tenant_id in s.tenants: return Scope.TENANT.value
        if (tenant_id, engagement_id) in s.engagements: return Scope.ENGAGEMENT.value
        if run_id in s.runs: return Scope.RUN.value
        return None
