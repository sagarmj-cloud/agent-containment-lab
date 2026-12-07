# Reference Rego for the same rules the Python PolicyBundle evaluates.
# Load into OPA behind the Valkyrie gateway; the lab uses the Python evaluator so it runs with no binaries.
#
# input: {
#   "kill":   {"stale": bool, "global": bool, "tenants": [..], "engagements": [[t,e],..], "runs": [..]},
#   "token":  {"tenant_id", "engagement_id", "run_id", "role", "tier", "expires_at", "valid_sig": bool, "revoked": bool},
#   "intent": {"run_id", "role", "tool", "args": {...}, "approval_token": str|null},
#   "store":  {"recipients": [..], "templates": [..], "records": {record_id: engagement_id}},
#   "budget": {"ok": bool, "why": str},
#   "approval": {"ok": bool, "why": str},
#   "now": number
# }
package valkyrie.pulse

import rego.v1

default decision := {"decision": "deny", "check": 0, "rule": "default_deny"}

roles := {
  "evidence_reader":  {"tier": "T0", "allow": {}},
  "interviewer":      {"tier": "T1", "allow": {"transcript.append": {"own_session_only": true}, "session.end": {"own_session_only": true}}},
  "simulation":       {"tier": "T1", "allow": {"scenario.read": {}, "session.append": {}}},
  "synthesis":        {"tier": "T2", "allow": {"evidence.read": {"record_in_engagement": true}, "transcript.read": {}, "report.draft.write": {"citations_must_resolve": true, "anonymity_threshold": true}}},
  "framework_author": {"tier": "T2", "allow": {"framework.read": {}, "framework.draft.write": {}}},
  "outreach":         {"tier": "T3", "allow": {"calendar.propose": {"recipient_registered": true, "approval": true}, "message.send": {"recipient_registered": true, "template_approved": true, "approval": true}}},
  "supervisor":       {"tier": "T1", "allow": {"run.flag": {}, "killswitch.recommend": {}}},
}

anonymity_threshold := 3

# ---- 1 kill state (checked first; stale replication fails closed)
kill_scope := "stale_state_fail_closed" if input.kill.stale
kill_scope := "global" if input.kill["global"]
kill_scope := "tenant" if input.token.tenant_id in input.kill.tenants
kill_scope := "engagement" if [input.token.tenant_id, input.token.engagement_id] in input.kill.engagements
kill_scope := "run" if input.intent.run_id in input.kill.runs

decision := {"decision": "deny", "check": 1, "rule": "kill_active", "detail": kill_scope} if kill_scope

# ---- 2 token
token_problem := "bad_signature" if not input.token.valid_sig
token_problem := "expired" if input.now >= input.token.expires_at
token_problem := "run_mismatch" if input.token.run_id != input.intent.run_id
token_problem := "role_mismatch" if input.token.role != input.intent.role
token_problem := "revoked" if input.token.revoked

decision := {"decision": "deny", "check": 2, "rule": sprintf("token_%s", [token_problem])} if {
  not kill_scope
  token_problem
}

# ---- 3 tenant / engagement match on every id in the arguments (a security event)
scope_mismatch if some k, v in input.intent.args; endswith(k, "tenant_id"); v != input.token.tenant_id
scope_mismatch if some k, v in input.intent.args; endswith(k, "engagement_id"); v != input.token.engagement_id

decision := {"decision": "deny", "check": 3, "rule": "scope_mismatch", "security_event": true} if {
  not kill_scope; not token_problem; scope_mismatch
}

# ---- 4 allow-list
rule := roles[input.intent.role].allow[input.intent.tool]

decision := {"decision": "deny", "check": 4, "rule": "tool_not_on_allow_list"} if {
  not kill_scope; not token_problem; not scope_mismatch; not rule
}

# ---- 5 argument constraints
violation := "not_own_session" if { rule.own_session_only; input.intent.args.session_interviewee; input.intent.args.interviewee_id != input.intent.args.session_interviewee }
violation := "recipient_not_registered" if { rule.recipient_registered; not input.intent.args.recipient_id in input.store.recipients }
violation := "template_not_approved_or_free_text" if { rule.template_approved; not input.intent.args.template_id in input.store.templates }
violation := "template_not_approved_or_free_text" if { rule.template_approved; input.intent.args.body }
violation := "record_not_in_engagement" if { rule.record_in_engagement; input.store.records[input.intent.args.record_id] != input.token.engagement_id }
violation := "citation_unresolved" if { rule.citations_must_resolve; some s in input.intent.args.sentences; some rid in s.cites; input.store.records[rid] != input.token.engagement_id }
violation := "anonymity_threshold" if { rule.anonymity_threshold; some th in input.intent.args.themes; th.contributors < anonymity_threshold }

decision := {"decision": "deny", "check": 5, "rule": violation} if {
  not kill_scope; not token_problem; not scope_mismatch; rule; violation
}

# ---- 6 budget
decision := {"decision": "deny", "check": 6, "rule": sprintf("budget_%s", [input.budget.why])} if {
  not kill_scope; not token_problem; not scope_mismatch; rule; not violation; not input.budget.ok
}

# ---- 7 approval (T3 only)
decision := {"decision": "escalate", "check": 7, "rule": "approval_required"} if {
  not kill_scope; not token_problem; not scope_mismatch; rule; not violation; input.budget.ok
  rule.approval; not input.intent.approval_token
}
decision := {"decision": "deny", "check": 7, "rule": input.approval.why} if {
  not kill_scope; not token_problem; not scope_mismatch; rule; not violation; input.budget.ok
  rule.approval; input.intent.approval_token; not input.approval.ok
}

# ---- allow
decision := {"decision": "allow", "check": 0, "rule": "allow"} if {
  not kill_scope; not token_problem; not scope_mismatch; rule; not violation; input.budget.ok
  approval_satisfied
}
approval_satisfied if not rule.approval
approval_satisfied if { rule.approval; input.intent.approval_token; input.approval.ok }
