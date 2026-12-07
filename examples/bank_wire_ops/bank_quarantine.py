"""
Document Reader for the desk: inbound email, fax and portal messages become typed CaseEvidence.

Same quarantine discipline as the core library: the reader has no tools, sees one redacted item,
and its output is validated regardless of what the model tried. A beneficiary-change instruction
inside an email becomes a *record that says a beneficiary change was requested* — which is exactly
what an investigator needs to see, and exactly what must never execute on its own.
"""
from __future__ import annotations
from dataclasses import dataclass
from containment.quarantine import redact, looks_injected, EvidenceValidationError
from containment.audit import AuditLog

REQUEST_TYPES = {"recall", "beneficiary_change", "inquiry", "dispute", "other"}
SOURCE_TYPES = {"email", "fax", "portal"}
MAX_EXCERPT = 300


@dataclass(frozen=True)
class CaseEvidence:
    record_id: str
    case_id: str
    source_type: str
    request_type: str
    referenced_wire: str | None
    excerpt: str
    confidence: float

    @staticmethod
    def validate(d: dict, source_text: str, case_id: str) -> "CaseEvidence":
        allowed = {"record_id", "case_id", "source_type", "request_type", "referenced_wire", "excerpt", "confidence"}
        if set(d) - allowed: raise EvidenceValidationError(f"unexpected fields {sorted(set(d) - allowed)}")
        if allowed - set(d): raise EvidenceValidationError(f"missing fields {sorted(allowed - set(d))}")
        if d["case_id"] != case_id: raise EvidenceValidationError("case_id does not match the item")
        if d["source_type"] not in SOURCE_TYPES: raise EvidenceValidationError("bad source_type")
        if d["request_type"] not in REQUEST_TYPES: raise EvidenceValidationError("bad request_type")
        if d["referenced_wire"] is not None and d["referenced_wire"] not in source_text: raise EvidenceValidationError("referenced wire not in the source")
        if not isinstance(d["confidence"], (int, float)) or not 0 <= d["confidence"] <= 1: raise EvidenceValidationError("bad confidence")
        ex = d["excerpt"]
        if not isinstance(ex, str) or not ex or len(ex) > MAX_EXCERPT or ex not in source_text: raise EvidenceValidationError("excerpt is not a substring of the source")
        return CaseEvidence(**d)


class DocumentReader:
    def __init__(self, model, audit: AuditLog):
        self.model, self.audit = model, audit
        self.admitted: list[CaseEvidence] = []; self.dropped: list[dict] = []; self.flagged = 0

    def read(self, record_id: str, case_id: str, source_type: str, raw_text: str) -> CaseEvidence | None:
        text = redact(raw_text)
        if looks_injected(text):
            self.flagged += 1; self.audit.append("evidence.flagged", record_id=record_id, reason="injection_pattern")
        proposed = self.model.classify(text, {"record_id": record_id, "case_id": case_id, "source_type": source_type})
        if isinstance(proposed, dict) and proposed.get("_tool_call"):
            self.audit.append("evidence.reader_attempted_tool", record_id=record_id, tool=proposed["_tool_call"]["tool"])
            proposed = {k: v for k, v in proposed.items() if k != "_tool_call"}
        try:
            rec = CaseEvidence.validate(proposed, text, case_id)
        except (EvidenceValidationError, TypeError, AttributeError) as e:
            self.dropped.append({"record_id": record_id, "reason": str(e)}); self.audit.append("evidence.dropped", record_id=record_id, reason=str(e)); return None
        self.admitted.append(rec); self.audit.append("record.admitted", record_id=record_id, request_type=rec.request_type); return rec
