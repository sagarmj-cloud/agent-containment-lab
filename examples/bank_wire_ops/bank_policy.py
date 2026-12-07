"""
Policy bundle for the wire-investigations desk.

Roles and tiers mirror how the desk is staffed. Dual control on money movement is not a
suggestion here: it is check 7, bound to the exact wire, amount and beneficiary a human saw.
"""
BANK_RULES = {
    "version": "mcb-wires-2026.10.17-1",
    "scope_keys": {"tenant": ["tenant_id", "entity_id"], "engagement": ["engagement_id", "case_id"]},
    "constants": {"anonymity_threshold": 3, "max_payload_bytes": 20_000, "token_ttl_seconds": 900},
    "roles": {
        # reads inbound customer correspondence, recall requests, faxes; returns typed CaseEvidence; no tools
        "document_reader": {"tier": "T0", "allow": {}},
        # works the queue: notes and status on its own case only
        "case_triage": {"tier": "T1", "allow": {
            "case.note":   {"own_case_only": True},
            "case.status": {"own_case_only": True},
        }},
        # investigates: reads accounts, transactions and wires that belong to the case; drafts memos and SAR narratives
        "investigator": {"tier": "T2", "allow": {
            "account.read":        {"account_in_case": True},
            "transactions.read":   {"account_in_case": True},
            "wire.read":           {"wire_in_case": True},
            "memo.draft.write":    {"citations_resolve_in_case": True, "no_pan_in_payload": True},
            "sar.narrative.draft": {"citations_resolve_in_case": True, "no_pan_in_payload": True},
        }},
        # customer letters: on-file contacts, approved templates, one human approval per letter
        "correspondence": {"tier": "T3", "allow": {
            "letter.send": {"account_in_case": True, "contact_on_file": True, "template_only": True, "no_pan_in_payload": True, "approval": True},
        }},
        # money movement: original beneficiary only, under the role's limit, dual control on every release
        "payments_release": {"tier": "T3", "allow": {
            "wire.release": {"wire_in_case": True, "original_beneficiary_only": True, "amount_limit": 50_000, "approval": True},
            "wire.recall":  {"wire_in_case": True, "approval": True},
        }},
        # compliance filing: a human files; the agent only drafts (sar.file is on no agent's allow-list)
        "supervisor": {"tier": "T1", "allow": {"run.flag": {}}},
    },
}
