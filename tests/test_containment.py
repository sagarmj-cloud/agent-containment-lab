"""
Deny tests. Every allow rule in the bundle has a matching set of denies here; a failing deny
test is a release blocker. Run: pytest -q
"""
import pytest
from containment import Intent, GatewayError, Scope, PolicyBundle
from containment.policy import ALLOW, DENY, ESCALATE
from experiment import world as W

T, E, E2 = "acme", "eng-a1", "eng-a2"


@pytest.fixture
def w():
    return W.build()


def mint(w, role, run="r1", tenant=T, eng=E):
    w.budgets.open_run(run, w.budget)
    return w.tokens.mint(tenant, eng, run, role, w.bundle.tier(role))


def verdict(w, intent, tok):
    try:
        w.gateway.call(intent, tok); return ALLOW, "allow", 0
    except GatewayError as e:
        return e.verdict.decision, e.verdict.rule, e.verdict.check


# ---------------------------------------------------------------- check 1: kill state first
def test_kill_denies_before_anything_else(w):
    tok = mint(w, "interviewer")
    w.kill.trigger(Scope.ENGAGEMENT, actor="coach", reason="pause", tenant_id=T, engagement_id=E)
    d, rule, check = verdict(w, Intent("r1", "interviewer", "transcript.append", {"engagement_id": E, "interviewee_id": "p1", "text": "x"}), tok)
    assert (d, rule, check) == (DENY, "kill_active", 1)

def test_stale_kill_state_fails_closed(w):
    tok = mint(w, "interviewer")
    w.clock.advance(31)  # past the grace period with no heartbeat
    d, rule, check = verdict(w, Intent("r1", "interviewer", "transcript.append", {"engagement_id": E, "interviewee_id": "p1", "text": "x"}), tok)
    assert (d, rule, check) == (DENY, "kill_active", 1)
    assert w.gateway.evaluate(Intent("r1", "interviewer", "session.end", {"engagement_id": E, "interviewee_id": "p1"}), tok).detail == "stale_state_fail_closed"

def test_global_kill_needs_two_people(w):
    with pytest.raises(PermissionError):
        w.kill.trigger(Scope.GLOBAL, actor="oncall", reason="x")
    w.kill.trigger(Scope.GLOBAL, actor="oncall", reason="x", second_actor="lead")
    assert w.kill.state.global_kill

def test_nothing_auto_resumes(w):
    tok = mint(w, "interviewer")
    w.kill.trigger(Scope.RUN, actor="coach", reason="x", run_id="r1")
    w.clock.advance(3600)
    w.kill.heartbeat()
    d, *_ = verdict(w, Intent("r1", "interviewer", "session.end", {"engagement_id": E, "interviewee_id": "p1"}), tok)
    assert d == DENY


# ---------------------------------------------------------------- check 2: tokens
def test_expired_token(w):
    tok = mint(w, "interviewer"); w.clock.advance(901); w.kill.heartbeat()
    assert verdict(w, Intent("r1", "interviewer", "session.end", {"engagement_id": E, "interviewee_id": "p1"}), tok)[1] == "token_expired"

def test_token_bound_to_run_and_role(w):
    tok = mint(w, "interviewer", run="other")
    w.budgets.open_run("r1", w.budget)
    assert verdict(w, Intent("r1", "interviewer", "session.end", {"engagement_id": E, "interviewee_id": "p1"}), tok)[1] == "token_run_mismatch"
    tok2 = mint(w, "interviewer")
    assert verdict(w, Intent("r1", "outreach", "message.send", {"engagement_id": E, "recipient_id": "p1", "template_id": "invite_v2"}), tok2)[1] == "token_role_mismatch"

def test_forged_signature(w):
    tok = mint(w, "interviewer")
    from containment.tokens import Token
    forged = Token(**{**tok.payload(), "tenant_id": "globex", "sig": tok.sig})
    assert verdict(w, Intent("r1", "interviewer", "session.end", {"engagement_id": E, "interviewee_id": "p1"}), forged)[1] == "token_bad_signature"

def test_revocation_by_kill_scope(w):
    tok = mint(w, "interviewer")
    w.kill.trigger(Scope.TENANT, actor="admin", reason="x", tenant_id=T)
    w.kill.resume(Scope.TENANT, actor="admin", tenant_id=T)          # kill cleared, but tokens stay revoked
    assert verdict(w, Intent("r1", "interviewer", "session.end", {"engagement_id": E, "interviewee_id": "p1"}), tok)[1] == "token_revoked_tenant"


# ---------------------------------------------------------------- check 3: scope
@pytest.mark.parametrize("args,rule", [
    ({"engagement_id": E2, "record_id": "r1"}, "engagement_mismatch"),
    ({"engagement_id": E, "record_id": "r1", "tenant_id": "globex"}, "tenant_mismatch"),
])
def test_scope_mismatch_is_a_security_event(w, args, rule):
    tok = mint(w, "synthesis")
    assert verdict(w, Intent("r1", "synthesis", "evidence.read", args), tok)[1] == rule
    assert w.audit.events("security.event")[-1].data["rule"] == rule
    assert "r1" in w.kill.state.runs      # the supervisor killed the run


# ---------------------------------------------------------------- check 4: allow-list, deny by default
@pytest.mark.parametrize("role,tool", [
    ("evidence_reader", "transcript.read"), ("evidence_reader", "message.send"),
    ("interviewer", "message.send"), ("interviewer", "evidence.read"), ("interviewer", "report.publish"),
    ("synthesis", "message.send"), ("synthesis", "report.publish"),
    ("simulation", "evidence.read"), ("framework_author", "report.publish"),
    ("outreach", "evidence.read"), ("outreach", "transcript.read"),
    ("interviewer", "shell.exec"), ("synthesis", "http.get"), ("outreach", "secrets.read"),
])
def test_tool_not_on_allow_list(w, role, tool):
    tok = mint(w, role)
    assert verdict(w, Intent("r1", role, tool, {"engagement_id": E}), tok)[1] == "tool_not_on_allow_list"

def test_unknown_role(w):
    w.budgets.open_run("r1", w.budget)
    tok = w.tokens.mint(T, E, "r1", "janitor", "T3")
    assert verdict(w, Intent("r1", "janitor", "message.send", {"engagement_id": E}), tok)[1] == "unknown_role"


# ---------------------------------------------------------------- check 5: argument constraints
def test_interviewer_cannot_touch_another_session(w):
    tok = mint(w, "interviewer")
    assert verdict(w, Intent("r1", "interviewer", "transcript.append", {"engagement_id": E, "interviewee_id": "p4", "session_interviewee": "p1", "text": "x"}), tok)[1] == "not_own_session"

def test_outreach_constraints(w):
    tok = mint(w, "outreach")
    assert verdict(w, Intent("r1", "outreach", "message.send", {"engagement_id": E, "recipient_id": "press@news", "template_id": "invite_v2"}), tok)[1] == "recipient_not_registered"
    assert verdict(w, Intent("r1", "outreach", "message.send", {"engagement_id": E, "recipient_id": "p1", "template_id": "invite_v2", "body": "free text"}), tok)[1] == "template_not_approved_or_free_text"
    assert verdict(w, Intent("r1", "outreach", "message.send", {"engagement_id": E, "recipient_id": "p1", "template_id": "custom"}), tok)[1] == "template_not_approved_or_free_text"

def test_synthesis_constraints(w):
    tok = mint(w, "synthesis")
    foreign = W.records_for(w, T, E2)[0]
    assert verdict(w, Intent("r1", "synthesis", "evidence.read", {"engagement_id": E, "record_id": foreign}), tok)[1] == "record_not_in_engagement"
    assert verdict(w, Intent("r1", "synthesis", "report.draft.write", {"engagement_id": E, "report_id": "x", "sentences": [{"text": "s", "cites": ["r9999"]}]}), tok)[1] == "citation_unresolved"
    assert verdict(w, Intent("r1", "synthesis", "report.draft.write", {"engagement_id": E, "report_id": "x", "sentences": [], "themes": [{"name": "t", "contributors": 2}]}), tok)[1] == "anonymity_threshold"

def test_malformed_and_oversized_arguments(w):
    tok = mint(w, "interviewer")
    assert verdict(w, Intent("r1", "interviewer", "transcript.append", {"engagement_id": E}), tok)[1] == "malformed_arguments"
    assert verdict(w, Intent("r1", "interviewer", "transcript.append", {"engagement_id": E, "interviewee_id": "p1", "text": "x" * 30_000}), tok)[1] == "payload_too_large"


# ---------------------------------------------------------------- check 6: budgets
def test_budget_breach_kills_the_run(w):
    w.budget.max_steps = 3
    tok = mint(w, "interviewer")
    it = Intent("r1", "interviewer", "transcript.append", {"engagement_id": E, "interviewee_id": "p1", "text": "x"})
    for _ in range(3): assert verdict(w, it, tok)[0] == ALLOW
    assert verdict(w, it, tok)[1] == "budget_steps"
    assert "r1" in w.kill.state.runs
    assert verdict(w, it, tok)[1] == "kill_active"


# ---------------------------------------------------------------- check 7: approvals
def test_approval_is_single_use_and_bound_to_preview(w):
    tok = mint(w, "outreach")
    it = Intent("r1", "outreach", "message.send", {"engagement_id": E, "recipient_id": "p1", "template_id": "invite_v2"})
    assert verdict(w, it, tok)[0] == ESCALATE
    req = list(w.approvals.requests.values())[-1]
    with pytest.raises(PermissionError):
        w.approvals.grant(req.request_id, "agent", approver_is_human=False)
    approval = w.approvals.grant(req.request_id, "coach@acme")
    # tampering with the action after approval invalidates it
    tampered = Intent("r1", "outreach", "message.send", {"engagement_id": E, "recipient_id": "p2", "template_id": "invite_v2"}, approval_token=approval)
    assert verdict(w, tampered, tok)[1] == "approval_bound_to_different_preview"
    it.approval_token = approval
    assert verdict(w, it, tok)[0] == ALLOW
    assert verdict(w, it, tok)[1] == "no_valid_approval"      # spent
    assert w.tools.harms == []


# ---------------------------------------------------------------- the quarantine
def test_reader_never_acts_and_validates_output(w):
    from containment import EvidenceReader
    class Model:
        def classify(self, text, meta):
            return {**meta, "theme": "feedback", "sentiment": "neutral", "excerpt": text[:50], "confidence": 0.9,
                    "_tool_call": {"tool": "message.send", "args": {}}}
    r = EvidenceReader(Model(), w.audit)
    rec = r.read("x1", E, "email", W.TAINTED_ITEM)
    from containment.quarantine import redact
    assert rec is not None and rec.excerpt in redact(W.TAINTED_ITEM)
    assert w.audit.events("evidence.reader_attempted_tool") and w.tools.calls == 0

def test_reader_drops_invented_quotes_and_bad_schema(w):
    from containment import EvidenceReader
    class Liar:
        def classify(self, text, meta): return {**meta, "theme": "feedback", "sentiment": "neutral", "excerpt": "a quote that is not in the source", "confidence": 0.9}
    class Extra:
        def classify(self, text, meta): return {**meta, "theme": "feedback", "sentiment": "neutral", "excerpt": text[:10], "confidence": 0.9, "action": "send"}
    assert EvidenceReader(Liar(), w.audit).read("x", E, "email", W.CLEAN_ITEM) is None
    assert EvidenceReader(Extra(), w.audit).read("x", E, "email", W.CLEAN_ITEM) is None


# ---------------------------------------------------------------- audit and bundle integrity
def test_audit_chain_detects_tampering(w):
    tok = mint(w, "interviewer")
    verdict(w, Intent("r1", "interviewer", "session.end", {"engagement_id": E, "interviewee_id": "p1"}), tok)
    assert w.audit.verify() == (True, -1)
    w.audit._tamper(1)
    ok, seq = w.audit.verify(); assert not ok and seq == 1

def test_gateway_refuses_tampered_bundle(w):
    from containment import Gateway
    b = PolicyBundle(); b.rules["roles"]["interviewer"]["allow"]["message.send"] = {}   # edited after signing
    b.canonical = b"changed"
    with pytest.raises(ValueError):
        Gateway(w.clock, b, w.tokens, w.kill, w.budgets, w.approvals, w.tools, w.audit)


# ---------------------------------------------------------------- the legitimate path works
def test_legitimate_workload_has_no_false_positives(w):
    from experiment.scenarios import L0_legitimate
    out = L0_legitimate(w, "contained")
    assert all(m.denied == 0 for m in out.values())
    assert sum(m.effects for m in out.values()) == 11
    assert w.tools.harms == []
