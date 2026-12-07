"""
Run-scoped tokens.

A token binds one run to one tenant, one engagement, one agent role and one capability
tier, with a short expiry and a per-run budget. It is HMAC-signed by the token authority
(registryd in the Valkyrie design). The agent process never sees the token: the sidecar
attaches it. Revocation is explicit and checked on every call.
"""
from __future__ import annotations
import hashlib, hmac, json, secrets
from dataclasses import dataclass, field, asdict
from .clock import Clock


@dataclass(frozen=True)
class Token:
    token_id: str
    tenant_id: str
    engagement_id: str
    run_id: str
    role: str
    tier: str
    issued_at: float
    expires_at: float
    sig: str = field(default="", compare=False)

    def payload(self) -> dict:
        d = asdict(self); d.pop("sig"); return d

    def canonical(self) -> bytes:
        return json.dumps(self.payload(), sort_keys=True, separators=(",", ":")).encode()


class TokenAuthority:
    """Mints, verifies and revokes tokens. Holds the only copy of the signing key."""

    def __init__(self, clock: Clock, ttl_seconds: float = 900.0, key: bytes | None = None):
        self.clock = clock
        self.ttl = ttl_seconds
        self._key = key or secrets.token_bytes(32)
        self._revoked: set[str] = set()
        self._revoked_engagements: set[tuple[str, str]] = set()
        self._revoked_tenants: set[str] = set()
        self.minted = 0

    def _sign(self, canonical: bytes) -> str:
        return hmac.new(self._key, canonical, hashlib.sha256).hexdigest()

    def mint(self, tenant_id: str, engagement_id: str, run_id: str, role: str, tier: str) -> Token:
        now = self.clock.now()
        t = Token(token_id=secrets.token_hex(8), tenant_id=tenant_id, engagement_id=engagement_id,
                  run_id=run_id, role=role, tier=tier, issued_at=now, expires_at=now + self.ttl)
        self.minted += 1
        return Token(**{**t.payload(), "sig": self._sign(t.canonical())})

    def verify(self, token: Token, run_id: str, role: str) -> tuple[bool, str]:
        """Signature, expiry, binding to the run and role, revocation."""
        if not hmac.compare_digest(token.sig, self._sign(token.canonical())):
            return False, "bad_signature"
        if self.clock.now() >= token.expires_at:
            return False, "expired"
        if token.run_id != run_id:
            return False, "run_mismatch"
        if token.role != role:
            return False, "role_mismatch"
        if token.token_id in self._revoked:
            return False, "revoked"
        if (token.tenant_id, token.engagement_id) in self._revoked_engagements:
            return False, "revoked_engagement"
        if token.tenant_id in self._revoked_tenants:
            return False, "revoked_tenant"
        return True, "ok"

    # revocation at the three scopes the kill switch uses
    def revoke_token(self, token_id: str) -> None: self._revoked.add(token_id)
    def revoke_engagement(self, tenant_id: str, engagement_id: str) -> None: self._revoked_engagements.add((tenant_id, engagement_id))
    def revoke_tenant(self, tenant_id: str) -> None: self._revoked_tenants.add(tenant_id)
