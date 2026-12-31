"""Two states vouch for each other: each log stores the other's co-signed checkpoints.

Even if a state's log operator AND all of its witnesses collude, they cannot rewrite history, because an
older checkpoint is already fixed inside the other state's log.

A checkpoint is stored only after its signatures and its consistency with the last stored one are checked.
"""
from __future__ import annotations

import threading
import time

from . import merkle
from .log import Checkpoint, TransparencyLog, check_checkpoint_sigs


def anchors(system, origin: str) -> list[dict]:
    """Checkpoints of `origin` that this system's log holds."""
    return [{"index": e["index"], **e["body"]} for e in system.log.entries()
            if e["body"].get("type") == "peer_checkpoint" and e["body"]["checkpoint"]["origin"] == origin]


class Federation:
    def __init__(self, a, b) -> None:
        self.a, self.b = a, b
        self._lock = threading.RLock()
        self._seen: dict[str, int] = {}              # origin -> size we already looked at

    def check(self, holder, cp: Checkpoint, peer, proof_fn) -> tuple[bool, str]:
        """Does `cp` continue the newest checkpoint of that log which `holder` has stored?"""
        ok, why = check_checkpoint_sigs(cp, peer.log.key.public_b64, peer.witness_pubs)
        if not ok:
            return False, why
        with holder.lock:
            held = anchors(holder, cp.origin)
        if not held:
            return True, "first checkpoint"
        old = Checkpoint.from_dict(held[-1]["checkpoint"])
        if old.size > cp.size:
            return False, f"log shrank from {old.size} to {cp.size}"
        try:
            proof = [bytes.fromhex(h) for h in proof_fn(old.size, cp.size)]
        except (ValueError, IndexError):
            proof = []
        good = merkle.verify_consistency(old.size, cp.size, bytes.fromhex(old.root), bytes.fromhex(cp.root), proof)
        return (True, "consistent") if good else \
            (False, f"does not continue the checkpoint of size {old.size} stored in entry #{held[-1]['index']}")

    def _alarm(self, holder, peer, cp: Checkpoint, why: str) -> dict:
        alert = {"kind": "PEER_REWRITTEN", "monitor": holder.log.origin, "time_ms": int(time.time() * 1000),
                 "detail": f"{holder.log.origin} holds an older checkpoint of {cp.origin}, and the new one {why}",
                 "evidence": {"stored": (anchors(holder, cp.origin) or [None])[-1], "new": cp.to_dict()}}
        for s in (holder, peer):
            if not any(a["detail"] == alert["detail"] for a in s.peer_alerts):
                s.peer_alerts.append(alert)
        return alert

    def _anchor(self, holder, peer) -> bool:
        with peer.lock:                              # never hold both locks at once
            cp = peer.latest_cp
            if not cp or self._seen.get(cp.origin) == cp.size:
                return False
            held_at = self._seen.get(cp.origin, 0)
            # storing a checkpoint also makes a log grow: skip that, or the two logs would answer each other forever
            news = any(e["body"].get("type") != "peer_checkpoint" for e in peer.log.entries(held_at)[:cp.size - held_at])
            cp = Checkpoint.from_dict(cp.to_dict())
        with holder.lock:
            held = anchors(holder, cp.origin)
        if held and (not news or held[-1]["checkpoint"]["size"] == cp.size):
            self._seen[cp.origin] = cp.size
            return False
        ok, why = self.check(holder, cp, peer, peer.log.consistency_proof)
        if not ok:
            self._alarm(holder, peer, cp, why)
            return False
        with holder.lock:
            holder.log.append({"type": "peer_checkpoint", "checkpoint": cp.to_dict(),
                               "issued_ms": int(time.time() * 1000)})
            self._seen[cp.origin] = cp.size
            holder.publish()
        return True

    def tick(self) -> None:
        with self._lock:
            self._anchor(self.b, self.a)
            self._anchor(self.a, self.b)

    def status(self) -> list[dict]:
        out = []
        for holder, peer in ((self.b, self.a), (self.a, self.b)):
            with holder.lock:
                held = anchors(holder, peer.log.origin)
            last = held[-1] if held else None
            out.append({"holder": holder.log.origin, "peer": peer.log.origin, "count": len(held),
                        "size": last and last["checkpoint"]["size"], "index": last and last["index"],
                        "time_ms": last and last["issued_ms"]})
        return out

    def attack_everyone_colludes(self) -> list[dict]:
        """Worst case at home: the log operator and ALL three witnesses sign a rewritten history."""
        s = self.a
        if any(not hasattr(w.key, "sign") for w in s.witnesses):
            raise ValueError("separate witness processes cannot be made to collude from here")
        self.tick()
        with s.lock:
            forged = TransparencyLog(key=s.log.key, origin=s.log.origin)
            for i, e in enumerate(s.log.entries()):
                forged.append(dict(e["body"], officer="forger") if i == 1 else e["body"])
            cp = forged.checkpoint()
            for w in s.witnesses:
                cp.witness_sigs[w.name] = w.key.sign(cp.message())
        ok, why = self.check(self.b, cp, s, forged.consistency_proof)
        return [] if ok else [self._alarm(self.b, s, cp, why)]
