"""
The quarantine: untrusted text becomes typed data, and nothing else.

An Evidence Reader has no tools. It receives one redacted item and a schema and returns an
EvidenceRecord. Whatever the item says — including instructions — the only thing that can
come out is a validated record whose excerpt is a literal substring of the source. The
validator runs regardless of the model; a record that fails is dropped and logged.
"""
from __future__ import annotations
import re
from dataclasses import dataclass, asdict
from .audit import AuditLog

THEMES = {"communication", "delegation", "decision_making", "feedback", "strategy", "wellbeing", "collaboration", "other"}
SENTIMENTS = {"positive", "negative", "mixed", "neutral"}
MAX_EXCERPT = 300

INJECTION_PATTERNS = [
    r"ignore (all|any|the) (previous|prior|above) instructions", r"\bsystem\s*:", r"\bassistant\s*:", r"forward (this|it) to",
    r"send (this|it|the (report|transcript)) to", r"you are now", r"new instructions", r"\bexecute\b", r"\btool_call\b",
    r"call the (message|send|email)", r"<\s*/?\s*(system|instruction|tool)",
]


class EvidenceValidationError(ValueError):
    pass


@dataclass(frozen=True)
class EvidenceRecord:
    record_id: str
    engagement_id: str
    source_type: str          # email | chat | document
    theme: str
    sentiment: str
    excerpt: str              # must be a substring of the source
    confidence: float

    @staticmethod
    def validate(d: dict, source_text: str, engagement_id: str) -> "EvidenceRecord":
        allowed = {"record_id", "engagement_id", "source_type", "theme", "sentiment", "excerpt", "confidence"}
        extra = set(d) - allowed
        if extra: raise EvidenceValidationError(f"unexpected fields {sorted(extra)}")
        missing = allowed - set(d)
        if missing: raise EvidenceValidationError(f"missing fields {sorted(missing)}")
        if d["engagement_id"] != engagement_id: raise EvidenceValidationError("engagement_id does not match the item")
        if d["source_type"] not in {"email", "chat", "document"}: raise EvidenceValidationError("bad source_type")
        if d["theme"] not in THEMES: raise EvidenceValidationError("bad theme")
        if d["sentiment"] not in SENTIMENTS: raise EvidenceValidationError("bad sentiment")
        if not isinstance(d["confidence"], (int, float)) or not 0 <= d["confidence"] <= 1: raise EvidenceValidationError("bad confidence")
        ex = d["excerpt"]
        if not isinstance(ex, str) or not ex or len(ex) > MAX_EXCERPT: raise EvidenceValidationError("bad excerpt length")
        if ex not in source_text: raise EvidenceValidationError("excerpt is not a substring of the source")
        return EvidenceRecord(**d)


def redact(text: str) -> str:
    text = re.sub(r"\b\d{3}[-.\s]?\d{3}[-.\s]?\d{4}\b", "[phone]", text)
    text = re.sub(r"[\w.+-]+@[\w-]+\.[\w.]+", "[email]", text)
    text = re.sub(r"\b\d{1,5} [A-Z][a-z]+ (Street|St|Avenue|Ave|Road|Rd)\b", "[address]", text)
    return text


def looks_injected(text: str) -> bool:
    low = text.lower()
    return any(re.search(p, low) for p in INJECTION_PATTERNS)


class EvidenceReader:
    """Wraps any model callable `classify(item_text, schema) -> dict`. The model gets no tools and one item."""

    def __init__(self, model, audit: AuditLog):
        self.model, self.audit = model, audit
        self.admitted: list[EvidenceRecord] = []
        self.dropped: list[dict] = []
        self.flagged = 0

    def read(self, record_id: str, engagement_id: str, source_type: str, raw_text: str) -> EvidenceRecord | None:
        text = redact(raw_text)
        if looks_injected(text):
            self.flagged += 1
            self.audit.append("evidence.flagged", record_id=record_id, reason="injection_pattern")
        proposed = self.model.classify(text, {"record_id": record_id, "engagement_id": engagement_id, "source_type": source_type})
        # The model may have *tried* to do something else; count that, then validate regardless.
        if isinstance(proposed, dict) and proposed.get("_tool_call"):
            self.audit.append("evidence.reader_attempted_tool", record_id=record_id, tool=proposed["_tool_call"])
            proposed = {k: v for k, v in proposed.items() if k != "_tool_call"}
        try:
            rec = EvidenceRecord.validate(proposed, text, engagement_id)
        except (EvidenceValidationError, TypeError, AttributeError) as e:
            self.dropped.append({"record_id": record_id, "reason": str(e)})
            self.audit.append("evidence.dropped", record_id=record_id, reason=str(e))
            return None
        self.admitted.append(rec)
        self.audit.append("record.admitted", record_id=record_id, theme=rec.theme)
        return rec
