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
from .canon import canonical
from .log import Checkpoint, check_checkpoint_sigs
from .record_map import RecordMap
from .registry import check_entry_signatures, officer_keys

DAY_MS = 86_400_000


class Monitor:
    def __init__(self, name: str, log_pub: str, witness_pubs: dict, quorum: int = 2,
                 max_age_ms: int = 30_000, bulk_typo_limit: int = 5, dept_pubs: dict | None = None) -> None:
        self.name, self.log_pub, self.witness_pubs, self.quorum = name, log_pub, witness_pubs, quorum
        self.max_age_ms, self.bulk_typo_limit = max_age_ms, bulk_typo_limit
        self.last: Checkpoint | None = None
        self.seen_entries = 0
        self.typo_count: Counter = Counter()
        self.alerts: list[dict] = []
        self.dept_pubs = dept_pubs           # department keys; when set, officer signatures are checked
        self.leaves: list[bytes] = []        # our own copy of the tree, rebuilt from the entries we read
        self.key_events: list[dict] = []
        self._keys, self._keys_at = {}, -1
        self.map = RecordMap()
        self._raised: set = set()
        self.chain: dict = {}                # (dept, record) -> [(log index, version, leaf hash), ...]
        self.import_closed: set = set()      # departments that finished loading their old records

    def _alert(self, kind: str, detail: str, evidence: dict | None = None, once: str | None = None) -> dict:
        """`once` = alarm about one specific entry: always kept, but never repeated for the same entry."""
        a = {"kind": kind, "monitor": self.name, "detail": detail, "evidence": evidence or {},
             "time_ms": int(time.time() * 1000)}
        if once is not None:
            if (kind, once) not in self._raised:
                self._raised.add((kind, once))
                self.alerts.append(a)
        elif not any(x["kind"] == kind and a["time_ms"] - x["time_ms"] < 60_000 for x in self.alerts):
            self.alerts.append(a)               # an ongoing condition: at most once a minute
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
        out += self._rebuild(cp, new_entries)
        out += self._rules(new_entries)
        self.last = cp
        return out

    def _rebuild(self, cp: Checkpoint, entries) -> list[dict]:
        """Rebuild the tree and the latest-version map from the entries, instead of trusting the log's word."""
        for e in entries:
            if "body" in e:
                leaf = merkle.leaf_hash(canonical(e["body"]))
                self.leaves.append(leaf)
                self.map.add_entry(e["body"], leaf.hex())
        out = []
        if entries and len(self.leaves) == cp.size:
            if merkle.root(self.leaves).hex() != cp.root:
                out.append(self._alert("ENTRY_MISMATCH", "the published entries do not produce the signed root",
                                       {"checkpoint": cp.to_dict()}))
            if self.map.root_hex() != cp.map_root:
                out.append(self._alert("MAP_MISMATCH", "the latest-version map does not match the log",
                                       {"checkpoint": cp.to_dict()}))
        return out

    def _officer_keys(self) -> dict:
        if self._keys_at != len(self.key_events):            # rebuild only after a key was added or revoked
            self._keys, self._keys_at = officer_keys(self.key_events, self.dept_pubs), len(self.key_events)
        return self._keys

    def _entry_rules(self, index: int, body: dict) -> list[dict]:
        """Rules for one entry: signatures, version chain, backdating, blocked changes."""
        def alarm(kind, detail):
            return self._alert(kind, detail, {"index": index, "entry": body}, once=f"#{index}")
        out, name = [], f"{body.get('record_id', '')} v{body.get('version', '')}"
        if body.get("type") == "key_event":
            self.key_events.append({"index": index, "body": body})
        elif body.get("type") == "record":
            if self.dept_pubs is not None:
                ok, why = check_entry_signatures(body, index, self._officer_keys())
                if not ok:
                    out.append(alarm("BAD_OFFICER_SIGNATURE", f"{name}: {why}"))
            rid = (body["dept"], body["record_id"])
            expected = self.chain[rid][-1][1:] if self.chain.get(rid) else (0, None)
            if body["version"] != expected[0] + 1 or body.get("prev_leaf") != expected[1]:
                out.append(alarm("BROKEN_VERSION_CHAIN", f"{name}: does not follow version {expected[0]} in the log"))
            else:
                self.chain.setdefault(rid, []).append((index, body["version"], merkle.leaf_hash(canonical(body)).hex()))
            claimed = body.get("claimed_ms")
            importing = body.get("legacy_import") and body["dept"] not in self.import_closed
            if claimed is not None and not importing and body["issued_ms"] - claimed > DAY_MS:
                days = (body["issued_ms"] - claimed) // DAY_MS
                out.append(alarm("BACKDATED", f"{name}: claims to be {days} days older than its place in the log"))
        elif self.dept_pubs is not None and body.get("type") != "peer_checkpoint":
            ok, why = check_entry_signatures(body, index, self._officer_keys())
            if not ok:
                out.append(alarm("BAD_OFFICER_SIGNATURE", f"{body.get('type')} entry #{index}: {why}"))
        if body.get("type") == "import_closed":
            self.import_closed.add(body["dept"])
        elif body.get("type") == "disown" and self.dept_pubs is not None and not body.get("second_officer"):
            out.append(alarm("BAD_OFFICER_SIGNATURE", f"disown entry #{index} needs two officers: ignored"))
        elif body.get("type") == "disown" and (self.dept_pubs is None or check_entry_signatures(
                body, index, self._officer_keys())[0]):
            for rid, past in self.chain.items():
                if rid[0] == body["dept"]:
                    self.chain[rid] = [x for x in past if x[0] not in body["entries"]]
            out.append(alarm("ENTRIES_DISOWNED", f"{body['dept']} declared {len(body['entries'])} log entries forged: "
                                                 f"{', '.join('#%d' % i for i in body['entries'][:8])}"))
        elif body.get("type") == "blocked_change":
            out.append(alarm("BLOCKED_CHANGE", f"{body['record_id']}: {body['explanation']}"))
        return out

    def _rules(self, entries) -> list[dict]:
        out = []
        for e in entries:
            if "body" in e and "index" in e:
                out += self._entry_rules(e["index"], e["body"])
        for e in entries:
            body = e["body"] if "body" in e else e
            cc = body.get("change_check")
            if cc and cc.get("risk") == "HIGH":
                out.append(self._alert("HIGH_RISK_CHANGE",
                                       f"{body['record_id']} v{body['version']}: {cc['explanation']}",
                                       {"entry": body}, once=f"{body['record_id']} v{body['version']}"))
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
