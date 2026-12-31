"""The SaKSI log: append-only SQLite storage + Merkle tree + signed checkpoints.

The `entries` table refuses UPDATE and DELETE (SQLite triggers), so the log can only grow.
"""
from __future__ import annotations

import json
import sqlite3
import time
from dataclasses import dataclass, asdict, field

from . import merkle
from .canon import canonical
from .keys import KeyPair, verify
from .record_map import RecordMap
from .tree import CachedTree


@dataclass
class Checkpoint:
    origin: str
    size: int
    root: str            # hex
    timestamp_ms: int
    log_sig: str = ""
    witness_sigs: dict = field(default_factory=dict)   # witness name -> signature
    map_root: str = ""   # hex root of the latest-version map ("" while no record is logged)

    def message(self) -> bytes:
        """The exact bytes the log and the witnesses sign."""
        msg = {"origin": self.origin, "size": self.size,
               "root": self.root, "timestamp_ms": self.timestamp_ms}
        if self.map_root:
            msg["map_root"] = self.map_root
        return canonical(msg)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Checkpoint":
        return cls(**d)


SCHEMA = """
CREATE TABLE IF NOT EXISTS entries (
  idx INTEGER PRIMARY KEY,
  body TEXT NOT NULL,
  leaf_hash TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS no_update BEFORE UPDATE ON entries
BEGIN SELECT RAISE(ABORT, 'SaKSI log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS no_delete BEFORE DELETE ON entries
BEGIN SELECT RAISE(ABORT, 'SaKSI log is append-only'); END;
"""


class TransparencyLog:
    def __init__(self, path: str = ":memory:", origin: str = "saksi.demo/log",
                 key: KeyPair | None = None) -> None:
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.executescript(SCHEMA)
        self.origin = origin
        self.key = key or KeyPair("log")
        self._leaves: list[bytes] = [bytes.fromhex(h) for (h,) in
                                     self.db.execute("SELECT leaf_hash FROM entries ORDER BY idx")]
        self._tree = CachedTree(self._leaves)
        self.map = RecordMap()
        for e in self.entries():
            self.map.add_entry(e["body"], e["leaf_hash"])

    # ---- writing -------------------------------------------------------
    def append(self, body: dict) -> int:
        """Add one entry (a dict with NO personal data). Returns its index."""
        data = canonical(body)
        lh = merkle.leaf_hash(data)
        idx = len(self._leaves)
        self.db.execute("INSERT INTO entries(idx, body, leaf_hash) VALUES (?,?,?)",
                        (idx, data.decode(), lh.hex()))
        self.db.commit()
        self._leaves.append(lh)
        self._tree.append(lh)
        self.map.add_entry(body, lh.hex())
        return idx

    # ---- reading -------------------------------------------------------
    @property
    def size(self) -> int:
        return len(self._leaves)

    def entry(self, idx: int) -> dict:
        row = self.db.execute("SELECT body FROM entries WHERE idx=?", (idx,)).fetchone()
        if row is None:
            raise IndexError(idx)
        return json.loads(row[0])

    def entries(self, start: int = 0) -> list[dict]:
        rows = self.db.execute("SELECT idx, body, leaf_hash FROM entries WHERE idx>=? ORDER BY idx",
                               (start,))
        return [{"index": i, "body": json.loads(b), "leaf_hash": h} for i, b, h in rows]

    def root(self, size: int | None = None) -> bytes:
        n = self.size if size is None else size
        return self._tree.root(n) if 0 < n <= self.size else merkle.root(self._leaves[:n])

    def checkpoint(self) -> Checkpoint:
        cp = Checkpoint(self.origin, self.size, self.root().hex(), int(time.time() * 1000),
                        map_root=self.map.root_hex())
        cp.log_sig = self.key.sign(cp.message())
        return cp

    def inclusion_proof(self, idx: int, size: int | None = None) -> list[str]:
        n = self.size if size is None else size
        return [h.hex() for h in self._tree.inclusion_proof(idx, n)]

    def consistency_proof(self, old_size: int, new_size: int | None = None) -> list[str]:
        n = self.size if new_size is None else new_size
        return [h.hex() for h in (self._tree.consistency_proof(old_size, n) if old_size else [])]


def check_checkpoint_sigs(cp: Checkpoint, log_pub: str, witness_pubs: dict, quorum: int = 2) -> tuple[bool, str]:
    """A checkpoint is trusted only if the log signed it AND at least `quorum` witnesses co-signed."""
    msg = cp.message()
    if not verify(log_pub, msg, cp.log_sig):
        return False, "log signature invalid"
    good = [w for w, s in cp.witness_sigs.items() if w in witness_pubs and verify(witness_pubs[w], msg, s)]
    if len(good) < quorum:
        return False, f"only {len(good)} of {quorum} required witness signatures"
    return True, f"signed by log + {len(good)} witnesses ({', '.join(sorted(good))})"
