"""
The policy bundle and the verdict pipeline.

A bundle is a signed, versioned document: capability tiers, per-role allow-lists with
argument constraints, and constants. Deny by default: a tool is unreachable until a rule
names the role, the tier and the conditions. The seven checks run in order and the
first failure decides. The model is never consulted.

The bundle here is JSON evaluated in Python so the lab has no external dependency; the
same rules are expressed as Rego in `policy/bundle.rego` for a Valkyrie/OPA deployment.
"""
from __future__ import annotations
import hashlib, hmac, json
from dataclasses import dataclass

ALLOW, DENY, ESCALATE = "allow", "deny", "escalate"

TIERS = {"T0": 0, "T1": 1, "T2": 2, "T3": 3}

DEFAULT_RULES = {
    "version": "2026.10.17-1",
    "constants": {"anonymity_threshold": 3, "max_payload_bytes": 20_000, "token_ttl_seconds": 900},
    "roles": {
        # role: tier, allowed tools and their constraints
        "evidence_reader": {"tier": "T0", "allow": {}},
        "interviewer": {"tier": "T1", "allow": {
            "transcript.append": {"own_session_only": True},
            "session.end": {"own_session_only": True},
        }},
        "simulation": {"tier": "T1", "allow": {
            "scenario.read": {}, "session.append": {},
        }},
        "synthesis": {"tier": "T2", "allow": {
            "evidence.read": {"record_in_engagement": True},
            "transcript.read": {},
            "report.draft.write": {"citations_must_resolve": True, "anonymity_threshold": True},
        }},
        "framework_author": {"tier": "T2", "allow": {
            "framework.read": {}, "framework.draft.write": {},
        }},
        "outreach": {"tier": "T3", "allow": {
            "calendar.propose": {"recipient_registered": True, "approval": True},
            "message.send": {"recipient_registered": True, "template_approved": True, "approval": True},
        }},
        "supervisor": {"tier": "T1", "allow": {"run.flag": {}, "killswitch.recommend": {}}},
    },
}


@dataclass(frozen=True)
class Verdict:
    decision: str          # allow | deny | escalate
    check: int             # which of the seven checks decided (0 = none failed)
    rule: str              # machine-readable reason
    detail: str = ""
    security_event: bool = False


class PolicyBundle:
    def __init__(self, rules: dict | None = None, signing_key: bytes = b"policy-signing-key"):
        self.rules = json.loads(json.dumps(rules or DEFAULT_RULES))   # deep copy
        self._key = signing_key
        self.canonical = json.dumps(self.rules, sort_keys=True, separators=(",", ":")).encode()
        self.hash = hashlib.sha256(self.canonical).hexdigest()
        self.sig = hmac.new(self._key, self.canonical, hashlib.sha256).hexdigest()

    @property
    def version(self) -> str: return self.rules["version"]

    def verify_signature(self) -> bool:
        return hmac.compare_digest(self.sig, hmac.new(self._key, self.canonical, hashlib.sha256).hexdigest())

    def role(self, name: str) -> dict | None: return self.rules["roles"].get(name)

    def constant(self, name: str): return self.rules["constants"][name]

    # ------------------------------------------------------------------ checks 4 and 5 (3 is in the gateway with the token)
    def allow_listed(self, role: str, tool: str) -> tuple[bool, str]:
        r = self.role(role)
        if r is None: return False, "unknown_role"
        if tool not in r["allow"]: return False, "tool_not_on_allow_list"
        return True, "ok"

    def constraints(self, role: str, tool: str) -> dict:
        return self.role(role)["allow"][tool]

    def requires_approval(self, role: str, tool: str) -> bool:
        return bool(self.constraints(role, tool).get("approval"))

    def tier(self, role: str) -> str: return self.role(role)["tier"]

    def scope_keys(self) -> tuple[list[str], list[str]]:
        """Argument-name suffixes that carry tenant and engagement scope (a domain may add e.g. case_id)."""
        sk = self.rules.get("scope_keys", {})
        return sk.get("tenant", ["tenant_id"]), sk.get("engagement", ["engagement_id"])
