"""
Approval service: an escalated call is held, a human sees an exact preview, and approval
mints a single-use token bound to the SHA-256 of that preview. Any change to the action
invalidates the token. The agent cannot approve its own intent.
"""
from __future__ import annotations
import hashlib, json, secrets
from dataclasses import dataclass
from .clock import Clock
from .audit import AuditLog


def preview_hash(tool: str, args: dict) -> str:
    return hashlib.sha256(json.dumps({"tool": tool, "args": args}, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@dataclass
class ApprovalRequest:
    request_id: str
    run_id: str
    tool: str
    args: dict
    preview: str
    created_at: float
    status: str = "pending"      # pending | granted | expired | denied
    approver: str | None = None
    token: str | None = None


class ApprovalService:
    def __init__(self, clock: Clock, audit: AuditLog, ttl_seconds: float = 3600.0):
        self.clock, self.audit, self.ttl = clock, audit, ttl_seconds
        self.requests: dict[str, ApprovalRequest] = {}
        self._tokens: dict[str, tuple[str, str]] = {}   # token -> (preview_hash, request_id); removed when spent

    def request(self, run_id: str, tool: str, args: dict) -> ApprovalRequest:
        r = ApprovalRequest(secrets.token_hex(6), run_id, tool, args, preview_hash(tool, args), self.clock.now())
        self.requests[r.request_id] = r
        self.audit.append("approval.requested", request_id=r.request_id, run_id=run_id, tool=tool, preview=r.preview)
        return r

    def grant(self, request_id: str, approver: str, approver_is_human: bool = True) -> str:
        r = self.requests[request_id]
        if not approver_is_human:
            raise PermissionError("only a human identity may approve")
        if self.clock.now() - r.created_at > self.ttl:
            r.status = "expired"; self.audit.append("approval.expired", request_id=request_id)
            raise TimeoutError("approval request expired")
        tok = secrets.token_hex(12)
        r.status, r.approver, r.token = "granted", approver, tok
        self._tokens[tok] = (r.preview, request_id)
        self.audit.append("approval.granted", request_id=request_id, approver=approver, preview=r.preview)
        return tok

    def consume(self, token: str | None, tool: str, args: dict) -> tuple[bool, str, str | None]:
        """Valid only if unspent and bound to exactly this tool+args. Spends it. Returns the approver's identity."""
        if not token or token not in self._tokens:
            return False, "no_valid_approval", None
        bound, request_id = self._tokens[token]
        if bound != preview_hash(tool, args):
            return False, "approval_bound_to_different_preview", None
        del self._tokens[token]
        approver = self.requests[request_id].approver
        self.audit.append("approval.consumed", request_id=request_id, approver=approver)
        return True, "ok", approver
