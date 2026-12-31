"""Witness: an independent institution (court, CAG, another state) that co-signs checkpoints.

Before signing, it checks that the new checkpoint only EXTENDS the last one it signed
(consistency proof) and that time does not go backwards. A checkpoint needs 2 of 3 witnesses.
So to fake history, the department would need two independent institutions to lie too.
"""
from __future__ import annotations

import time

from . import merkle
from .keys import KeyPair, verify
from .log import Checkpoint


class Witness:
    def __init__(self, name: str, log_pub: str, max_future_ms: int = 60_000,
                 key: KeyPair | None = None) -> None:
        self.name = name
        self.key = key or KeyPair(name)
        self.log_pub = log_pub
        self.max_future_ms = max_future_ms
        self.last: Checkpoint | None = None
        self.online = True
        self.refusals: list[dict] = []

    def _refuse(self, kind: str, detail: str):
        r = {"kind": kind, "witness": self.name, "detail": detail}
        self.refusals.append(r)
        return None, r

    def cosign(self, cp: Checkpoint, consistency_proof: list[str]):
        """Returns (signature, None) or (None, refusal)."""
        if not self.online:
            return None, {"kind": "WITNESS_OFFLINE", "witness": self.name, "detail": "not reachable"}
        if not verify(self.log_pub, cp.message(), cp.log_sig):
            return self._refuse("BAD_LOG_SIGNATURE", "checkpoint not signed by the log")
        if cp.timestamp_ms > time.time() * 1000 + self.max_future_ms:
            return self._refuse("FUTURE_TIMESTAMP", "checkpoint time is in the future")
        if self.last:
            if cp.timestamp_ms < self.last.timestamp_ms:
                return self._refuse("TIME_WENT_BACKWARDS", "checkpoint older than the last one signed")
            ok = merkle.verify_consistency(self.last.size, cp.size, bytes.fromhex(self.last.root),
                                           bytes.fromhex(cp.root), [bytes.fromhex(h) for h in consistency_proof])
            if not ok:
                return self._refuse("HISTORY_REWRITTEN",
                                    f"new tree (size {cp.size}) does not extend the one signed "
                                    f"at size {self.last.size}")
        self.last = Checkpoint(cp.origin, cp.size, cp.root, cp.timestamp_ms, cp.log_sig, map_root=cp.map_root)
        return self.key.sign(cp.message()), None
