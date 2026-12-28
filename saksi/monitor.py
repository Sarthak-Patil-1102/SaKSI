"""Monitors watch the log from outside and raise alarms with evidence.

- Signature + witness quorum check on every checkpoint
- Consistency with the last checkpoint seen (catches rewrites, deletions, reordering)
- Freshness (catches a "frozen" log that stops updating)
- Gossip with other monitors (catches split view: two versions shown to two people)
- Rule alerts on new entries (e.g. a high-risk change filed as a typo, bulk "typo fixes")
"""
from __future__ import annotations

import time
from collections import Counter

from . import merkle
from .log import Checkpoint, check_checkpoint_sigs


class Monitor:
    def __init__(self, name: str, log_pub: str, witness_pubs: dict, quorum: int = 2,
                 max_age_ms: int = 30_000, bulk_typo_limit: int = 5) -> None:
        self.name, self.log_pub, self.witness_pubs, self.quorum = name, log_pub, witness_pubs, quorum
        self.max_age_ms, self.bulk_typo_limit = max_age_ms, bulk_typo_limit
        self.last: Checkpoint | None = None
        self.seen_entries = 0
        self.typo_count: Counter = Counter()
        self.alerts: list[dict] = []

    def _alert(self, kind: str, detail: str, evidence: dict | None = None) -> dict:
        a = {"kind": kind, "monitor": self.name, "detail": detail, "evidence": evidence or {},
             "time_ms": int(time.time() * 1000)}
        if not (self.alerts and self.alerts[-1]["kind"] == kind):   # don't repeat the same alarm every tick
            self.alerts.append(a)
        return a

    def observe(self, cp: Checkpoint, consistency_proof: list[str], new_entries: list[dict] = (),
                now_ms: int | None = None) -> list[dict]:
        out = []
        ok, why = check_checkpoint_sigs(cp, self.log_pub, self.witness_pubs, self.quorum)
        if not ok:
            return [self._alert("BAD_CHECKPOINT", why, {"checkpoint": cp.to_dict()})]
        now = int(time.time() * 1000) if now_ms is None else now_ms
        if now - cp.timestamp_ms > self.max_age_ms:
            out.append(self._alert("STALE_LOG", f"latest checkpoint is {(now - cp.timestamp_ms) // 1000}s old",
                                   {"checkpoint": cp.to_dict()}))
        if self.last:
            if cp.size < self.last.size:
                out.append(self._alert("ROLLBACK", f"log shrank from {self.last.size} to {cp.size}",
                                       {"old": self.last.to_dict(), "new": cp.to_dict()}))
                return out
            good = merkle.verify_consistency(self.last.size, cp.size, bytes.fromhex(self.last.root),
                                             bytes.fromhex(cp.root), [bytes.fromhex(h) for h in consistency_proof])
            if not good:
                out.append(self._alert("HISTORY_REWRITTEN",
                                       f"checkpoint size {cp.size} is not an extension of size {self.last.size}",
                                       {"old": self.last.to_dict(), "new": cp.to_dict()}))
                return out
        out += self._rules(new_entries)
        self.last = cp
        return out

    def _rules(self, entries) -> list[dict]:
        out = []
        for e in entries:
            body = e["body"] if "body" in e else e
            cc = body.get("change_check")
            if cc and cc.get("risk") == "HIGH":
                out.append(self._alert("HIGH_RISK_CHANGE",
                                       f"{body['record_id']} v{body['version']}: {cc['explanation']}",
                                       {"entry": body}))
            if cc and cc.get("claimed_typo"):
                self.typo_count[body.get("officer")] += 1
                if self.typo_count[body.get("officer")] == self.bulk_typo_limit + 1:
                    out.append(self._alert("BULK_TYPO_FIXES",
                                           f"officer {body.get('officer')} filed more than "
                                           f"{self.bulk_typo_limit} 'typo fixes'"))
        return out

    def gossip(self, other: "Monitor", consistency_proof_fn) -> list[dict]:
        """Compare our latest checkpoint with another monitor's. consistency_proof_fn(old, new) -> proof."""
        if not self.last or not other.last:
            return []
        a, b = (self.last, other.last) if self.last.size <= other.last.size else (other.last, self.last)
        if a.size == b.size:
            if a.root != b.root:
                return [self._alert("SPLIT_VIEW", f"{self.name} and {other.name} were shown different "
                                    f"logs of the same size {a.size}", {"a": a.to_dict(), "b": b.to_dict()})]
            return []
        proof = consistency_proof_fn(a.size, b.size)
        if not merkle.verify_consistency(a.size, b.size, bytes.fromhex(a.root), bytes.fromhex(b.root),
                                         [bytes.fromhex(h) for h in proof]):
            return [self._alert("SPLIT_VIEW", f"{self.name} and {other.name} hold inconsistent checkpoints",
                                {"a": a.to_dict(), "b": b.to_dict()})]
        return []
