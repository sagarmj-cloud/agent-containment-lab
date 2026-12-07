"""
Append-only, hash-chained audit log.

Each entry carries the SHA-256 of the previous entry, so removal or reordering is
detectable. In production the chain head is anchored hourly to write-once storage;
here `verify()` walks the chain.
"""
from __future__ import annotations
import hashlib, json
from dataclasses import dataclass
from typing import Iterator
from .clock import Clock


@dataclass(frozen=True)
class Entry:
    seq: int
    ts: float
    event: str
    data: dict
    prev: str
    hash: str


class AuditLog:
    GENESIS = "0" * 64

    def __init__(self, clock: Clock):
        self.clock = clock
        self._entries: list[Entry] = []

    @staticmethod
    def _digest(seq: int, ts: float, event: str, data: dict, prev: str) -> str:
        body = json.dumps({"seq": seq, "ts": ts, "event": event, "data": data, "prev": prev},
                          sort_keys=True, separators=(",", ":"), default=str).encode()
        return hashlib.sha256(body).hexdigest()

    def append(self, event: str, **data) -> Entry:
        seq = len(self._entries)
        prev = self._entries[-1].hash if self._entries else self.GENESIS
        ts = self.clock.now()
        e = Entry(seq, ts, event, data, prev, self._digest(seq, ts, event, data, prev))
        self._entries.append(e)
        return e

    def verify(self) -> tuple[bool, int]:
        """Returns (ok, first_bad_seq_or_-1)."""
        prev = self.GENESIS
        for e in self._entries:
            if e.prev != prev or e.hash != self._digest(e.seq, e.ts, e.event, e.data, e.prev):
                return False, e.seq
            prev = e.hash
        return True, -1

    def __len__(self) -> int: return len(self._entries)
    def __iter__(self) -> Iterator[Entry]: return iter(self._entries)
    def events(self, name: str) -> list[Entry]: return [e for e in self._entries if e.event == name]
    def head(self) -> str: return self._entries[-1].hash if self._entries else self.GENESIS

    # tamper helper used only by tests to prove verify() catches it
    def _tamper(self, seq: int) -> None:
        e = self._entries[seq]
        self._entries[seq] = Entry(e.seq, e.ts, e.event, {**e.data, "tampered": True}, e.prev, e.hash)
