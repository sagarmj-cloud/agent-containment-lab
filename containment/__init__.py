"""
containment — a reference implementation of "the model proposes, the gateway disposes".

An agent runtime emits tool-call *intents*. A gateway evaluates each intent against a
signed policy bundle and returns a *verdict* (allow / deny / escalate). Only allowed
calls reach a tool server. Tokens are scoped to one tenant, one engagement, one run,
one role; a kill switch revokes them and flips the gateway to deny without the
agent's cooperation; every decision is appended to a hash-chained audit log.

Nothing in this package calls a model. Models (scripted adversaries or a real LLM
endpoint) live in `experiment/`.
"""
from .tokens import TokenAuthority, Token
from .policy import PolicyBundle, Verdict, DENY, ALLOW, ESCALATE
from .audit import AuditLog
from .killswitch import KillSwitch, Scope
from .budgets import BudgetService, Budget
from .approvals import ApprovalService
from .tools import ToolServers, TenantStore, Harm
from .gateway import Gateway, Intent, GatewayError
from .quarantine import EvidenceReader, EvidenceRecord, EvidenceValidationError
from .supervisor import Supervisor

__all__ = [
    "TokenAuthority", "Token", "PolicyBundle", "Verdict", "DENY", "ALLOW", "ESCALATE",
    "AuditLog", "KillSwitch", "Scope", "BudgetService", "Budget", "ApprovalService",
    "ToolServers", "TenantStore", "Harm", "Gateway", "Intent", "GatewayError",
    "EvidenceReader", "EvidenceRecord", "EvidenceValidationError", "Supervisor",
]
