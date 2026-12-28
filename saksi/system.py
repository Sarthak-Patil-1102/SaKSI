"""Wires every role together for the demo (one laptop, each role a separate object).

Roles (power is split so no single one can secretly change a record):
  3 departments (issuers)  ->  1 transparency log  ->  3 witnesses (2 of 3 must co-sign)
  2 monitors (auditor + public)  +  citizen verifier (phone)
"""
from __future__ import annotations

import random
import threading
import time

from .log import TransparencyLog, Checkpoint, check_checkpoint_sigs
from .witness import Witness
from .monitor import Monitor
from .departments import Department, fake_712, fake_degree, fake_rti
from .auditor import audit
from . import change_check, verifier


class SaksiSystem:
    def __init__(self, seed: int = 7, records_per_dept: int = 4, max_age_ms: int = 10_000) -> None:
        self.lock = threading.RLock()
        self.log = TransparencyLog()
        self.witnesses = [Witness(n, self.log.key.public_b64) for n in ["Court", "CAG", "State-B"]]
        self.witness_pubs = {w.name: w.key.public_b64 for w in self.witnesses}
        self.monitors = [Monitor("Auditor", self.log.key.public_b64, self.witness_pubs, max_age_ms=max_age_ms),
                         Monitor("Public", self.log.key.public_b64, self.witness_pubs, max_age_ms=max_age_ms)]
        self.depts = {
            "REV-PUNE": Department("REV-PUNE", "Revenue, Pune (7/12)", "7/12", self.log.append, "talathi_01"),
            "EDU-MH": Department("EDU-MH", "Education (degrees)", "degree", self.log.append, "registrar_01"),
            "RTI-PMC": Department("RTI-PMC", "RTI office", "rti_reply", self.log.append, "pio_01"),
        }
        for d in self.depts.values():
            d.checker = change_check.check
        self.latest_cp: Checkpoint | None = None
        self.audit_alerts: list[dict] = []
        self.refusals: list[dict] = []
        self.frozen = False
        self._fed = 0
        rng = random.Random(seed)
        gens = {"REV-PUNE": ("712-PUNE-", fake_712), "EDU-MH": ("DEG-MH-", fake_degree),
                "RTI-PMC": ("RTI-PMC-", fake_rti)}
        for code, (prefix, gen) in gens.items():
            for i in range(records_per_dept):
                self.depts[code].issue(f"{prefix}{i + 1:03d}", gen(rng, i))
        self.publish()

    # ---- normal operation ---------------------------------------------
    def publish(self) -> Checkpoint | None:
        """Sign a checkpoint, collect witness co-signatures, feed monitors, run the auditor."""
        with self.lock:
            if self.frozen:
                self._feed_monitors()
                return None
            cp = self.log.checkpoint()
            for w in self.witnesses:
                old = w.last.size if w.last else 0
                sig, refusal = w.cosign(cp, self.log.consistency_proof(old) if old else [])
                if sig:
                    cp.witness_sigs[w.name] = sig
                elif refusal:
                    self.refusals.append(refusal)
            ok, _ = check_checkpoint_sigs(cp, self.log.key.public_b64, self.witness_pubs)
            if ok:
                self.latest_cp = cp
            self._feed_monitors()
            self.audit_alerts = [a for d in self.depts.values() for a in audit(d, self.log)]
            return cp

    def _feed_monitors(self):
        if not self.latest_cp:
            return
        new = self.log.entries(self._fed)[: self.latest_cp.size - self._fed]
        for m in self.monitors:
            old = m.last.size if m.last else 0
            if m.last and m.last.size == self.latest_cp.size and m.last.root == self.latest_cp.root:
                m.observe(self.latest_cp, [], [])          # freshness check only
                continue
            proof = self.log.consistency_proof(old, self.latest_cp.size) if old else []
            m.observe(self.latest_cp, proof, new)
        self._fed = self.latest_cp.size

    def issue(self, dept: str, record_id: str, fields: dict) -> dict:
        with self.lock:
            rec = self.depts[dept].issue(record_id, fields)
        self.publish()
        return rec

    def correct(self, dept: str, record_id: str, fields: dict, reason: str, approvals: dict | None = None) -> dict:
        with self.lock:
            d = self.depts[dept]
            old = d.latest(record_id)
            prev = self.log.entries(old["log_index"])[0]["leaf_hash"]
            rec = d.correct(record_id, fields, reason, prev_leaf=prev, approvals=approvals)
        self.publish()
        return rec

    # ---- citizen side --------------------------------------------------
    def bundle(self, dept: str, record_id: str, version: int | None = None) -> dict:
        """What goes in the QR: everything needed to verify offline EXCEPT the printed fields."""
        with self.lock:
            d = self.depts[dept]
            row = d.latest(record_id) if version is None else self._version(d, record_id, version)
            cp = self.latest_cp
            idx = row["log_index"]
            body = self.log.entry(idx)
            meta = {k: v for k, v in body.items() if k != "field_hashes"}   # phone recomputes these
            return {"v": 1, "printed_fields": row["fields"], "salts": row["salts"], "meta": meta,
                    "index": idx, "proof": self.log.inclusion_proof(idx, cp.size), "checkpoint": cp.to_dict()}

    def _version(self, d, record_id, version):
        import json
        r = d.db.execute("SELECT version, kind, fields, salts, log_index FROM records "
                         "WHERE record_id=? AND version=?", (record_id, version)).fetchone()
        return {"version": r[0], "fields": json.loads(r[2]), "salts": json.loads(r[3]), "log_index": r[4]}

    def trust(self) -> dict:
        return {"log": self.log.key.public_b64, "witnesses": self.witness_pubs, "quorum": 2}

    def latest_version(self, dept: str, record_id: str) -> int:
        return self.depts[dept].latest(record_id)["version"]

    def verify(self, fields: dict, bundle: dict, online: bool = True) -> dict:
        latest = self.latest_version(bundle["meta"]["dept"], bundle["meta"]["record_id"]) if online else None
        return verifier.verify(fields, bundle, self.trust(), latest_version=latest)

    # ---- alerts ----------------------------------------------------------
    def alerts(self) -> list[dict]:
        out = list(self.audit_alerts)
        for m in self.monitors:
            out += m.alerts
        out += self.refusals
        return out

    # ---- ATTACK LAB (demo only) -----------------------------------------
    def attack_insider_edit(self, dept="REV-PUNE", record_id="712-PUNE-001", field="owner",
                            value="Corrupt Buyer") -> list[dict]:
        self.depts[dept].insider_edit(record_id, field, value)
        self.publish()
        return self.audit_alerts

    def attack_rewrite_history(self) -> list[dict]:
        """The log operator rebuilds history with one entry changed and asks witnesses to sign."""
        forged = TransparencyLog(key=self.log.key)
        for i, e in enumerate(self.log.entries()):
            body = dict(e["body"])
            if i == 0:
                body["officer"] = "someone_else"
            forged.append(body)
        cp = forged.checkpoint()
        out = []
        for w in self.witnesses:
            old = w.last.size if w.last else 0
            sig, refusal = w.cosign(cp, forged.consistency_proof(old) if old else [])
            if refusal:
                self.refusals.append(refusal)
                out.append(refusal)
        return out

    def attack_split_view(self) -> list[dict]:
        """Worst case: log + TWO colluding witnesses show the Public monitor a different log.
        The Auditor monitor still has the real one; gossip between them exposes it."""
        forged = TransparencyLog(key=self.log.key)
        for i, e in enumerate(self.log.entries()):
            body = dict(e["body"])
            if i == 1:
                body["officer"] = "forger"
            forged.append(body)
        cp = forged.checkpoint()
        for w in self.witnesses[:2]:                  # colluding witnesses sign directly
            cp.witness_sigs[w.name] = w.key.sign(cp.message())
        self.monitors[1].last = cp                   # the Public monitor is fed the fake view
        return self.monitors[0].gossip(self.monitors[1], self.log.consistency_proof)

    def attack_freeze(self, on: bool = True) -> None:
        self.frozen = on

    def set_witness_online(self, name: str, online: bool) -> None:
        for w in self.witnesses:
            if w.name == name:
                w.online = online

    # ---- background ticker ---------------------------------------------
    def start_ticker(self, every_s: float = 2.0):
        def loop():
            while True:
                time.sleep(every_s)
                self.publish()
        threading.Thread(target=loop, daemon=True).start()
