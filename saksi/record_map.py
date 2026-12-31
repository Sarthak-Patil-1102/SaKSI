"""Verifiable map: proves the LATEST version of a record, or that a record does not exist.

The Merkle log proves "this entry is in". It cannot prove "nothing newer exists". The map does:
every record ID has exactly one place in a sparse Merkle tree (its hashed key), and that place
holds the latest version. The map root is part of the checkpoint the witnesses co-sign.

  empty = 32 zero bytes, leaf = SHA-256(0x02 | key | value), node = SHA-256(0x03 | left | right)
A subtree with a single record is collapsed into its leaf, so a proof has about log2(n) hashes.
"""
from __future__ import annotations

import hashlib

from .canon import canonical

EMPTY = bytes(32)


def _h(*parts: bytes) -> bytes:
    return hashlib.sha256(b"".join(parts)).digest()


def map_key(dept: str, record_id: str) -> bytes:
    return _h(canonical([dept, record_id]))


def map_value(version: int, leaf_hex: str, status: str) -> bytes:
    return _h(canonical({"latest": version, "leaf": leaf_hex, "status": status}))


def _bit(key: bytes, depth: int) -> int:
    return key[depth >> 3] >> (7 - (depth & 7)) & 1


class RecordMap:
    def __init__(self) -> None:
        self.state: dict[tuple[str, str], dict] = {}
        self._past: dict[tuple[str, str], list] = {}    # every accepted version: (log index, state)
        self._count = 0                                 # entries fed so far = index of the next one
        self._items: dict[bytes, bytes] = {}
        self._nodes: dict | None = None          # cached node hashes, keyed by (depth, first position)

    def add_entry(self, body: dict, leaf_hex: str) -> None:
        """Feed one log entry. Anyone holding the log can rebuild the same map."""
        index, self._count = self._count, self._count + 1
        if body.get("type") == "disown" and body.get("second_officer"):
            self._disown(body)
        if body.get("type") != "record":
            return
        rid = (body["dept"], body["record_id"])
        old = self.state.get(rid)
        if old and body["version"] <= old["latest"]:
            return                               # a second "v1" never replaces the real chain
        status = "revoked" if body.get("kind") == "revoke" else "active"
        self.state[rid] = {"latest": body["version"], "leaf": leaf_hex, "status": status}
        self._past.setdefault(rid, []).append((index, self.state[rid]))
        self._items[map_key(*rid)] = map_value(body["version"], leaf_hex, status)
        self._nodes = None

    def _disown(self, body: dict) -> None:
        """Forged entries stay in the log, but the record goes back to its last genuine version."""
        bad = set(body["entries"])
        for rid, past in list(self._past.items()):
            if rid[0] != body["dept"] or not any(i in bad for i, _ in past):
                continue
            keep = [(i, st) for i, st in past if i not in bad]
            self._nodes = None
            if keep:
                st = keep[-1][1]
                self._past[rid], self.state[rid] = keep, st
                self._items[map_key(*rid)] = map_value(st["latest"], st["leaf"], st["status"])
            else:
                del self._past[rid], self.state[rid], self._items[map_key(*rid)]

    def _build(self) -> None:
        self._keys = sorted(self._items)
        self._nodes = {}
        self._hash(0, len(self._keys), 0)

    def _split(self, lo: int, hi: int, depth: int) -> int:
        """First position in [lo, hi) whose key has a 1 bit at this depth."""
        while lo < hi:
            mid = (lo + hi) // 2
            if _bit(self._keys[mid], depth):
                hi = mid
            else:
                lo = mid + 1
        return lo

    def _hash(self, lo: int, hi: int, depth: int) -> bytes:
        if lo == hi:
            return EMPTY
        if hi - lo == 1:
            k = self._keys[lo]
            return _h(b"\x02", k, self._items[k])
        cached = self._nodes.get((lo, hi, depth))
        if cached is None:
            m = self._split(lo, hi, depth)
            cached = _h(b"\x03", self._hash(lo, m, depth + 1), self._hash(m, hi, depth + 1))
            self._nodes[(lo, hi, depth)] = cached
        return cached

    def root_hex(self) -> str:
        """Hex root, or "" when no record has been logged yet."""
        if not self._items:
            return ""
        if self._nodes is None:
            self._build()
        return self._hash(0, len(self._keys), 0).hex()

    def prove(self, dept: str, record_id: str) -> dict:
        key = map_key(dept, record_id)
        self.root_hex()
        lo, hi, depth, path = 0, len(self._items), 0, []
        while hi - lo > 1:
            m = self._split(lo, hi, depth)
            left, right = self._hash(lo, m, depth + 1), self._hash(m, hi, depth + 1)
            if _bit(key, depth):
                path.append(left.hex())
                lo = m
            else:
                path.append(right.hex())
                hi = m
            depth += 1
        end = None
        if hi - lo == 1:
            k = self._keys[lo]
            end = {"key": k.hex(), "value": self._items[k].hex()}
        return {"dept": dept, "record_id": record_id, "state": self.state.get((dept, record_id)),
                "path": path, "end": end}


def verify_map_proof(proof: dict, map_root_hex: str) -> str:
    """Returns "present" (the state shown is the latest), "absent" (no such record), or "invalid"."""
    try:
        key = map_key(proof["dept"], proof["record_id"])
        path, end, state = proof["path"], proof["end"], proof["state"]
        if len(path) > 256:
            return "invalid"
        if end is None:
            node = EMPTY
        else:
            ek, ev = bytes.fromhex(end["key"]), bytes.fromhex(end["value"])
            if len(ek) != 32 or len(ev) != 32 or any(_bit(ek, d) != _bit(key, d) for d in range(len(path))):
                return "invalid"
            node = _h(b"\x02", ek, ev)
        for depth in range(len(path) - 1, -1, -1):
            sib = bytes.fromhex(path[depth])
            node = _h(b"\x03", sib, node) if _bit(key, depth) else _h(b"\x03", node, sib)
        if node.hex() != map_root_hex:
            return "invalid"
        if end is not None and end["key"] == key.hex():
            ok = state and map_value(state["latest"], state["leaf"], state["status"]).hex() == end["value"]
            return "present" if ok else "invalid"
        return "absent" if state is None else "invalid"
    except (KeyError, TypeError, ValueError):
        return "invalid"
