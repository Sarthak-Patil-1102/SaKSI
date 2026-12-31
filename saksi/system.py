"""Wires every role together for the demo (one laptop, each role a separate object).

Roles (power is split so no single one can secretly change a record):
  5 departments (issuers)  ->  1 transparency log  ->  3 witnesses (2 of 3 must co-sign)
  2 monitors (auditor + public)  +  citizen verifier (phone)

SaksiSystem() keeps everything in memory. SaksiSystem(data_dir="...") saves the log, databases and keys,
so papers printed before a restart still verify.
"""
from __future__ import annotations

import datetime as dt
import functools
import inspect
import json
import os
import random
import threading
import time
from pathlib import Path

from .keys import KeyPair
from .log import TransparencyLog, Checkpoint, check_checkpoint_sigs
from .witness import Witness
from .monitor import Monitor
from .departments import Department, fake_712, fake_degree, fake_rti, fake_licence, fake_tender
from .auditor import audit
from .registry import KeyRegistry, disowned_entries, officer_keys
from .rti import RtiDesk
from .tenders import TenderDesk
from .canon import canonical
from . import change_check, evidence, note, patterns, vc, verifier

# code, name, record type, officer, second officer, ID prefix, generator
DEPTS = [
    ("REV-PUNE", "Revenue, Pune (7/12)", "7/12", "talathi_01", "tehsildar_02", "712-PUNE-", fake_712),
    ("EDU-MH", "Education (degrees)", "degree", "registrar_01", "controller_02", "DEG-MH-", fake_degree),
    ("RTI-PMC", "RTI office", "rti_reply", "pio_01", "appellate_02", "RTI-PMC-", fake_rti),
    ("HLT-PMC", "Health (licences)", "licence", "inspector_01", "medical_officer_02", "LIC-PMC-", fake_licence),
    ("PWD-PMC", "Procurement (tenders)", "tender_award", "engineer_01", "commissioner_02", "AWD-PMC-", fake_tender),
]
STATE_B = [("REV-STB", "Revenue, State B (7/12)", "7/12", "patwari_01", "tehsildar_b2", "712-STB-", fake_712)]
WITNESSES = ("Court", "CAG", "State-B")


def _atomic(cls):
    """Every public operation holds the lock from start to finish.

    Without this, a second request could run between "entry added" and "checkpoint signed", and be refused.
    """
    def locked(fn):
        @functools.wraps(fn)
        def run(self, *a, **k):
            with self.lock:
                return fn(self, *a, **k)
        return run
    for name, fn in list(vars(cls).items()):
        if inspect.isfunction(fn) and not name.startswith("_") and name != "start_ticker":
            setattr(cls, name, locked(fn))
    return cls


@_atomic
class SaksiSystem:
    def __init__(self, seed: int = 7, records_per_dept: int = 4, max_age_ms: int = 10_000,
                 data_dir: str | None = None, origin: str = "saksi.demo/log", depts: list | None = None,
                 witnesses: list | None = None, log_key: KeyPair | None = None,
                 plots: int | None = None) -> None:
        """plots: how many land records to create (for the village map), some with an older history."""
        self.lock = threading.RLock()
        self.dir = Path(data_dir) if data_dir else None
        if self.dir:
            self.dir.mkdir(parents=True, exist_ok=True)
        config = depts or DEPTS
        saved = self._load_keys()
        self._saved = saved
        self.log = TransparencyLog(self._path("log"), origin=origin, key=saved.get("log") or log_key)
        if self.log.size and not saved:
            raise RuntimeError(f"{self.dir} has a log but no keys.json: the old keys are needed to continue it")
        self.registry = KeyRegistry(self.log.append, saved.get("depts"), saved.get("officers"))
        for code, *_ in config:
            self.registry.add_department(code)
        self.dept_pubs = {c: k.public_b64 for c, k in self.registry.dept_keys.items()}
        self.witnesses = witnesses or [Witness(n, self.log.key.public_b64, key=saved.get("witnesses", {}).get(n))
                                       for n in WITNESSES]
        for w in self.witnesses:
            last = saved.get("last", {}).get(w.name)
            if last and isinstance(w, Witness):
                w.last = Checkpoint.from_dict(last)          # a witness never forgets what it signed
        self.witness_pubs = {w.name: w.key.public_b64 for w in self.witnesses}
        self.monitors = [Monitor(n, self.log.key.public_b64, self.witness_pubs, max_age_ms=max_age_ms,
                                 dept_pubs=self.dept_pubs) for n in ("Auditor", "Public")]
        self.depts = {code: Department(code, name, rtype, self.log.append, officer, path=self._path(code),
                                       registry=self.registry)
                      for code, name, rtype, officer, *_ in config}
        for d in self.depts.values():
            d.checker = change_check.check
            d.guard = lambda rid, d=d: self._guard(d, rid)
        self.rti = RtiDesk(self.depts["RTI-PMC"], self.log) if "RTI-PMC" in self.depts else None
        self.tenders = TenderDesk(self.depts["PWD-PMC"], self.log) if "PWD-PMC" in self.depts else None
        self.latest_cp: Checkpoint | None = None
        self.audit_alerts: list[dict] = []
        self.refusals: list[dict] = []
        self.notices: list[dict] = []        # messages to record owners (simulated SMS, never on the log)
        self.copies: dict = {}               # demo: the citizen's paper copy, kept before an attack
        self.secret_attack: dict | None = None
        self.others: dict = {}               # other states' logs: origin -> their trust list, or a function
        self.peer_alerts: list[dict] = []    # raised by federation.py
        self._pattern_cache: tuple = (-1, {"links": [], "findings": []})
        self.frozen = False
        self._fed = 0
        self._refusing: set = set()
        self._trust_cache: tuple = (-1, {})
        if not self.log.size:
            self._seed(config, seed, records_per_dept, plots)
        self._save_keys()
        self.publish()

    # ---- first start and saving ---------------------------------------
    def _seed(self, config, seed: int, per_dept: int, plots: int | None) -> None:
        rng = random.Random(seed)
        for code, _, _, officer, second, *_ in config:
            self.registry.add_officer(officer, code)
            self.registry.add_officer(second, code)
        for code, _, _, _, _, prefix, gen in config:
            for i in range(plots if plots and gen is fake_712 else per_dept):
                old = {"legacy_import": True, "claimed_ms": int(time.time() * 1000) - 3000 * 86_400_000}
                self.depts[code].issue(f"{prefix}{i + 1:03d}", gen(rng, i), old if plots and gen is fake_712 else None)
        if plots:
            self._seed_history()
        for d in self.depts.values():            # from now on, "old" records count as backdated
            d.append_signed({"type": "import_closed", "dept": d.code, "issued_ms": int(time.time() * 1000)})
        if self.rti:
            today = dt.date.today()
            for n, (office, age, took) in enumerate([("Water Supply", 50, 20), ("Water Supply", 45, None),
                                                     ("Roads", 60, 40), ("Roads", 10, None), ("Health", 40, 12)], 1):
                got = today - dt.timedelta(days=age)
                self.rti.receive(f"APP-{n:03d}", office, f"Synthetic question {n}", got)
                if took:
                    self.rti.reply(f"APP-{n:03d}", "Synthetic reply", got + dt.timedelta(days=took))

    def _seed_history(self) -> None:
        """Give three plots an older history, loaded as an import: these dates are claimed, not proven."""
        now = int(time.time() * 1000)
        for n, sales in ((2, [(1500, "Kavita More"), (400, "Rahul Pawar")]), (6, [(900, "Sunita Gaikwad")]),
                         (9, [(2200, "Vikas Jadhav"), (1100, "Meera Patil"), (200, "Amol Kulkarni")])):
            rid = f"712-PUNE-{n:03d}"
            d = self.depts["REV-PUNE"]
            if not d.latest(rid):
                continue
            for days, owner in sales:
                d.correct(rid, dict(d.latest(rid)["fields"], owner=owner), "registered sale (old record)",
                          prev_leaf=self._prev(d.code, rid), approvals={"deed_no": "OLD", "owner_otp": True},
                          more={"legacy_import": True, "claimed_ms": now - days * 86_400_000})

    def _path(self, name: str) -> str:
        return str(self.dir / f"{name}.db") if self.dir else ":memory:"

    def _load_keys(self) -> dict:
        f = self.dir / "keys.json" if self.dir else None
        if not f or not f.exists():
            return {}
        d = json.loads(f.read_text())
        load = KeyPair.from_private_b64
        return {"log": load("log", d["log"]), "last": d["last"],
                "witnesses": {n: load(n, k) for n, k in d["witnesses"].items()},
                "depts": {n: load(n, k) for n, k in d["depts"].items()},
                "officers": {n: {"dept": o["dept"], "key": load(n, o["key"])} for n, o in d["officers"].items()}}

    def _save_keys(self) -> None:
        """Demo storage only. In production each role keeps its own key in secure hardware."""
        if not self.dir:
            return
        local = [w for w in self.witnesses if isinstance(w, Witness)]
        data = {"log": self.log.key.private_b64(),
                "witnesses": {w.name: w.key.private_b64() for w in local},
                "last": {w.name: w.last.to_dict() for w in local if w.last},
                "depts": {n: k.private_b64() for n, k in self.registry.dept_keys.items()},
                "officers": {n: {"dept": o["dept"], "key": o["key"].private_b64()}
                             for n, o in self.registry.officers.items()}}
        tmp = self.dir / "keys.json.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(data, f)
        tmp.replace(self.dir / "keys.json")

    def _guard(self, dept, record_id: str) -> None:
        """Never build a new version on top of a tampered database row."""
        bad = audit(dept, self.log, record_id, self._disowned(dept.code))
        if bad:
            raise PermissionError(f"the database copy does not match the log ({bad[0]['kind']}): repair it first")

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
                    self._refusing -= {x for x in self._refusing if x[0] == w.name}
                elif refusal and (w.name, refusal["kind"]) not in self._refusing:
                    self._refusing.add((w.name, refusal["kind"]))       # report once, not every tick
                    self.refusals.append(refusal)
            ok, _ = check_checkpoint_sigs(cp, self.log.key.public_b64, self.witness_pubs)
            if ok:
                self.latest_cp = cp
            self._feed_monitors()
            self.audit_alerts = [a for d in self.depts.values() for a in audit(d, self.log, disowned=self._disowned(d.code))]
            for f in self.patterns()["findings"]:
                self.audit_alerts.append({"kind": "FRAUD_PATTERN", "dept": f["dept"], "rule": f["rule"],
                                          "detail": f"{f['text']}: {', '.join(f['records'])}"})
            self._save_keys()
            return cp

    def _disowned(self, dept: str) -> set:
        return set(self._lists()["disowned"].get(dept, []))

    def patterns(self) -> dict:
        with self.lock:
            if self._pattern_cache[0] != self.log.size:
                self._pattern_cache = (self.log.size, patterns.find(self.depts, self.log.entries()))
            return self._pattern_cache[1]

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
        self.monitors[0].gossip(self.monitors[1], self.log.consistency_proof)

    def issue(self, dept: str, record_id: str, fields: dict) -> dict:
        with self.lock:
            if (dept, record_id) in self.log.map.state:
                raise ValueError(f"{record_id} already exists: file a correction instead")
            rec = self.depts[dept].issue(record_id, fields)
        self.publish()
        return rec

    def correct(self, dept: str, record_id: str, fields: dict, reason: str, approvals: dict | None = None) -> dict:
        with self.lock:
            d = self.depts[dept]
            try:
                rec = d.correct(record_id, fields, reason, prev_leaf=self._prev(dept, record_id), approvals=approvals)
            except PermissionError as e:
                self._log_blocked(d, record_id, str(e))
                raise
            cc = self.log.entry(rec["log_index"]).get("change_check", {})
            if cc.get("risk") in ("MEDIUM", "HIGH") or set(cc.get("changed_fields", [])) & change_check.IDENTITY_FIELDS:
                self.notify(dept, record_id, f"{record_id} was changed to v{rec['version']} by {d.officer}: "
                                             f"{', '.join(cc['changed_fields'])}. Not you? Object at the office.")
        self.publish()
        return rec

    def revoke(self, dept: str, record_id: str, reason: str, second_officer: str | None = None) -> dict:
        with self.lock:
            d = self.depts[dept]
            rec = d.revoke(record_id, reason, prev_leaf=self._prev(dept, record_id), second=second_officer)
            self.notify(dept, record_id, f"{record_id} was REVOKED by {d.officer}.")
        self.publish()
        return rec

    def _prev(self, dept: str, record_id: str) -> str:
        state = self.log.map.state.get((dept, record_id))
        if not state:
            raise KeyError(record_id)
        return state["leaf"]

    def _log_blocked(self, d, record_id: str, why: str) -> None:
        """A refused change is evidence too, so the attempt goes on the public log."""
        d.append_signed({"type": "blocked_change", "dept": d.code, "record_id": record_id,
                         "explanation": why, "issued_ms": int(time.time() * 1000)})
        self.notify(d.code, record_id, f"A change to {record_id} was attempted and blocked.")
        self.publish()

    def notify(self, dept: str, record_id: str, text: str) -> None:
        self.notices.append({"dept": dept, "record_id": record_id, "text": text, "time_ms": int(time.time() * 1000)})

    def repair(self, bundle: dict) -> dict:
        """Put a tampered or deleted row back, using a paper copy that verifies against the log."""
        with self.lock:
            m, f = bundle["meta"], bundle["printed_fields"]
            if self.verify(f, bundle)["status"] == "red":
                raise PermissionError("this copy does not match the log, so it cannot be used for a repair")
            db = self.depts[m["dept"]].db
            db.execute("INSERT OR REPLACE INTO records VALUES (?,?,?,?,?,?)",
                       (m["record_id"], m["version"], m["kind"], json.dumps(f, ensure_ascii=False),
                        json.dumps(bundle["salts"]), bundle["index"]))
            db.commit()
        self.publish()
        return {"repaired": m["record_id"], "version": m["version"]}

    def key_action(self, action: str, officer: str) -> dict:
        with self.lock:
            if officer not in self.registry.officers:
                raise KeyError(officer)
            out = self.registry.rotate(officer) if action == "rotate" else {"revoked": self.registry.revoke(officer)}
        self.publish()
        return out

    # ---- citizen side --------------------------------------------------
    def bundle(self, dept: str, record_id: str, version: int | None = None) -> dict:
        """What goes in the QR: everything needed to verify offline EXCEPT the printed fields."""
        with self.lock:
            d = self.depts[dept]
            row = d.latest(record_id) if version is None else self._version(d, record_id, version)
            cp = self.latest_cp
            idx = row["log_index"]
            if not cp or idx >= cp.size:
                raise ValueError("not in a co-signed checkpoint yet: the log is frozen, or fewer than 2 witnesses sign")
            body = self.log.entry(idx)
            meta = {k: v for k, v in body.items() if k != "field_hashes"}   # phone recomputes these
            return {"v": 1, "printed_fields": row["fields"], "salts": row["salts"], "meta": meta,
                    "index": idx, "proof": self.log.inclusion_proof(idx, cp.size), "checkpoint": cp.to_dict()}

    def _version(self, d, record_id, version):
        r = d.db.execute("SELECT version, kind, fields, salts, log_index FROM records "
                         "WHERE record_id=? AND version=?", (record_id, version)).fetchone()
        return {"version": r[0], "fields": json.loads(r[2]), "salts": json.loads(r[3]), "log_index": r[4]}

    def trust(self) -> dict:
        """Everything a phone saves: the pinned keys, plus the officer-key and newer-version lists."""
        with self.lock:
            out = {"origin": self.log.origin, "log": self.log.key.public_b64, "witnesses": self.witness_pubs,
                   "quorum": 2, **self._lists()}
        others = {o: (x() if callable(x) else x) for o, x in self.others.items()}
        return dict(out, others=others) if others else out

    def _lists(self) -> dict:
        """Officer keys, newer versions and disowned entries: rebuilt from the log when it grows, and signed."""
        if self._trust_cache[0] != self.log.size:
            entries = self.log.entries()
            keys = officer_keys(entries, self.dept_pubs)
            lists = {"officers": keys, "disowned": disowned_entries(entries, keys),
                     "superseded": {f"{d}|{r}": {"version": x["latest"], "revoked": x["status"] == "revoked"}
                                    for (d, r), x in self.log.map.state.items()
                                    if x["latest"] > 1 or x["status"] == "revoked"},
                     "list_size": self.log.size}
            lists["lists_sig"] = self.log.key.sign(canonical(lists))
            self._trust_cache = (self.log.size, lists)
        return self._trust_cache[1]

    def latest_version(self, dept: str, record_id: str) -> int:
        """From the LOG, not from the department database, which may have been edited."""
        return self.log.map.state[(dept, record_id)]["latest"]

    def lookup(self, dept: str, record_id: str) -> dict:
        """Proof of the latest version, or proof that no such record exists."""
        with self.lock:
            if not self.latest_cp or self.latest_cp.map_root != self.log.map.root_hex():
                raise ValueError("waiting for a co-signed checkpoint")
            return {"proof": self.log.map.prove(dept, record_id), "checkpoint": self.latest_cp.to_dict()}

    def history(self, dept: str, record_id: str) -> list[dict]:
        with self.lock:
            return [e for e in self.log.entries() if e["body"].get("dept") == dept
                    and e["body"].get("record_id") == record_id and e["body"]["type"] != "access"]

    # ---- views for citizens, auditors and the village map ----------------
    def open_record(self, dept: str, record_id: str, officer: str, purpose: str) -> dict:
        """An official opens a record. That is logged too, so the citizen can see who looked and why."""
        with self.lock:
            d = self.depts[dept]
            rec, o = d.latest(record_id), self.registry.officers.get(officer)
            if not rec:
                raise KeyError(record_id)
            if not o or o["dept"] != dept:
                raise PermissionError(f"{officer} is not an officer of {dept}")
            now = int(time.time() * 1000)
            recent = [e for e in self.accesses(dept, record_id) if e["officer"] == officer and e["purpose"] == purpose
                      and now - e["time_ms"] < 60_000]
            if not recent:                       # clicking twice in a minute is one visit
                self.log.append(self.registry.sign_entry(
                    {"type": "access", "dept": dept, "record_id": record_id, "purpose": purpose, "issued_ms": now},
                    officer))
        if not recent:
            self.publish()
        return rec

    def accesses(self, dept: str, record_id: str) -> list[dict]:
        with self.lock:
            return [{"officer": b["officer"], "purpose": b["purpose"], "time_ms": b["issued_ms"], "index": e["index"]}
                    for e in self.log.entries() for b in [e["body"]]
                    if b.get("type") == "access" and b["dept"] == dept and b["record_id"] == record_id]

    def flags(self, dept: str, record_id: str) -> list[str]:
        """Open alarms about one record."""
        kinds = {a["kind"] for a in self.audit_alerts if a.get("record_id") == record_id and a.get("dept") == dept}
        for f in self.patterns()["findings"]:
            if f["dept"] == dept and record_id in f["records"] and f["rule"] != "many_blocked":
                kinds.add("FRAUD_PATTERN")
        for a in self.monitors[1].alerts:
            e = a["evidence"].get("entry") or {}
            # a BLOCKED attempt changed nothing: it must not count against the honest owner
            if e.get("dept") == dept and e.get("record_id") == record_id and a["kind"] != "BLOCKED_CHANGE":
                kinds.add(a["kind"])
        return sorted(kinds)

    def plots(self, dept: str = "REV-PUNE") -> list[dict]:
        """Every land record the LOG knows, so a deleted one still shows up on the map."""
        red = {"DB_TAMPERED", "RECORD_DELETED", "NOT_IN_LOG", "KEY_MISUSE", "BACKDATED", "BROKEN_VERSION_CHAIN",
               "BAD_OFFICER_SIGNATURE"}
        with self.lock:
            d, out = self.depts[dept], []
            for (code, rid), st in sorted(self.log.map.state.items()):
                if code != dept:
                    continue
                row, flags = d.latest(rid), self.flags(dept, rid)
                changed = next((a.get("fields") for a in self.audit_alerts if a["kind"] == "DB_TAMPERED"
                                and a.get("record_id") == rid), None)
                status = "red" if red & set(flags) else "revoked" if st["status"] == "revoked" else \
                    "amber" if flags else "green"
                out.append({"record_id": rid, "version": st["latest"], "status": status, "flags": flags,
                            "changed": changed, "fields": row["fields"] if row else None})
            return out

    def timeline(self, dept: str, record_id: str) -> list[dict]:
        """Every version with the date it took effect, each checked against the log."""
        with self.lock:
            bad = {a["version"] for a in audit(self.depts[dept], self.log, record_id, self._disowned(dept))}
            out = []
            for row in self.depts[dept].all_rows():
                if row["record_id"] != record_id:
                    continue
                b = self.log.entry(row["log_index"])
                old = bool(b.get("legacy_import"))
                out.append({"version": row["version"], "kind": row["kind"], "fields": row["fields"],
                            "from_ms": b["claimed_ms"] if old else b["issued_ms"], "imported": old,
                            "logged_ms": b["issued_ms"], "index": row["log_index"], "officer": b["officer"],
                            "second_officer": b.get("second_officer"), "reason": b["reason"],
                            "risk": (b.get("change_check") or {}).get("risk"), "matches_log": row["version"] not in bad})
            if not out:
                raise KeyError(record_id)
            return out

    def share(self, dept: str, record_id: str, show: list[str]) -> dict:
        """A bundle that shows only some fields. The others are replaced by their hashes."""
        b = self.bundle(dept, record_id)
        unknown = set(show) - set(b["printed_fields"])
        if unknown or not set(show) - {"synthetic"}:
            raise ValueError("choose at least one of this record's fields")
        hashes = self.log.entry(b["index"])["field_hashes"]
        keep = set(show) | ({"synthetic"} & set(b["printed_fields"]))
        return dict(b, printed_fields={k: v for k, v in b["printed_fields"].items() if k in keep},
                    salts={k: v for k, v in b["salts"].items() if k in keep},
                    hidden={k: h for k, h in hashes.items() if k not in keep})

    # ---- stolen key drill -------------------------------------------------
    def key_report(self, officer: str) -> dict:
        """Every record this officer's keys ever signed, sorted into genuine and forged."""
        with self.lock:
            o = self.registry.officers[officer]
            ledger, gone = self.depts[o["dept"]].ledger(), self._disowned(o["dept"])
            out = {"officer": officer, "dept": o["dept"], "genuine": [], "forged": [], "disowned": []}
            for e in self.log.entries():
                b = e["body"]
                if b.get("type") == "record" and officer in (b.get("officer"), b.get("second_officer")):
                    group = "genuine" if e["index"] in ledger else "disowned" if e["index"] in gone else "forged"
                    out[group].append({"index": e["index"], "record_id": b["record_id"], "version": b["version"]})
            return out

    def contain(self, officer: str) -> dict:
        """After a theft: replace the key, and publicly disown what the thief signed. Real papers stay valid."""
        with self.lock:
            rep = self.key_report(officer)
            new = self.registry.rotate(officer)
            forged = [x["index"] for x in rep["forged"]]
            if forged:
                partner = next(n for n, o in self.registry.officers.items() if o["dept"] == rep["dept"] and n != officer)
                self.log.append(self.registry.sign_entry(
                    {"type": "disown", "dept": rep["dept"], "entries": forged, "reason": f"key of {officer} was stolen",
                     "issued_ms": int(time.time() * 1000)}, officer, partner))
        self.publish()
        return {"disowned": forged, "still_valid": len(rep["genuine"]), **new}

    def share_checkpoint(self, d: dict) -> dict:
        """A phone reports a checkpoint it saw in a QR. A different history means a split view."""
        cp = Checkpoint.from_dict(d)
        ok, why = check_checkpoint_sigs(cp, self.log.key.public_b64, self.witness_pubs)
        if not ok or cp.origin != self.log.origin:
            return {"consistent": None, "reason": why if not ok else "a different log"}
        with self.lock:
            if cp.size <= self.log.size and self.log.root(cp.size).hex() == cp.root:
                return {"consistent": True, "reason": "same history as this log"}
            self.monitors[1]._alert("SPLIT_VIEW", f"a phone holds a signed checkpoint (size {cp.size}) "
                                                  f"that does not fit this log",
                                    {"a": d, "b": self.latest_cp.to_dict()}, once=cp.root)
            return {"consistent": False, "reason": "the phone was shown a different history"}

    def evidence_pack(self, dept: str, record_id: str) -> bytes:
        with self.lock:
            entries = [e for e in self.history(dept, record_id) if e["body"]["type"] == "record"]
            if not entries:
                raise KeyError(record_id)
            last = entries[-1]
            try:
                b = self.bundle(dept, record_id)
                result = self.verify(b["printed_fields"], b)
            except TypeError:                       # deleted from the database: the log still proves it existed
                b = {"index": last["index"], "checkpoint": self.latest_cp.to_dict(),
                     "proof": self.log.inclusion_proof(last["index"], self.latest_cp.size), "log_entry": last["body"]}
                result = {"status": "deleted", "reason": "In the log, but missing from the department database"}
            related = [a for a in self.alerts() if a.get("record_id") == record_id or record_id in a.get("detail", "")
                       or a["kind"] in ("HISTORY_REWRITTEN", "SPLIT_VIEW")]
            return evidence.build(record_id, b, last, result, self.trust(), related)

    def credential(self, dept: str, record_id: str) -> dict:
        b = self.bundle(dept, record_id)
        officer = self.depts[dept].officer
        return vc.issue(b, officer, self.registry.officers[officer]["key"])

    def did_document(self, dept: str) -> dict:
        return vc.did_document(dept, self.trust()["officers"])

    def checkpoint_note(self) -> str:
        """The latest checkpoint in the C2SP text format."""
        signers = {w.name: w.key for w in self.witnesses if isinstance(w, Witness) and w.name in self.latest_cp.witness_sigs}
        return note.render(self.latest_cp, self.log.key, signers)

    def verify(self, fields: dict, bundle: dict, online: bool = True) -> dict:
        state = self.log.map.state.get((bundle["meta"].get("dept"), bundle["meta"].get("record_id")))
        latest = state["latest"] if online and state else None
        return verifier.verify(fields, bundle, self.trust(), latest_version=latest)

    # ---- alerts ----------------------------------------------------------
    def alerts(self) -> list[dict]:
        out = list(self.audit_alerts)
        for m in self.monitors:
            out += m.alerts
        out += self.refusals + self.peer_alerts
        return out

    # ---- ATTACK LAB (demo only) -----------------------------------------
    def attack_insider_edit(self, dept="REV-PUNE", record_id="712-PUNE-001", field="owner",
                            value="Corrupt Buyer") -> list[dict]:
        rec = self.depts[dept].latest(record_id)
        if not rec or field not in rec["fields"]:
            raise KeyError(record_id)
        self._keep_copy(dept, record_id)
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
        if any(not hasattr(w.key, "sign") for w in self.witnesses):
            raise ValueError("separate witness processes cannot be made to collude from here")
        for w in self.witnesses[:2]:                  # colluding witnesses sign directly
            cp.witness_sigs[w.name] = w.key.sign(cp.message())
        real = self.monitors[1].last
        self.monitors[1].last = cp                   # the Public monitor is fed the fake view
        self.forged_cp = cp                          # a phone that saw this one can expose it too
        out = self.monitors[0].gossip(self.monitors[1], self.log.consistency_proof)
        self.monitors[1].last = real                 # caught: the fake view stays only as evidence
        return out

    def _keep_copy(self, dept: str, record_id: str) -> None:
        if not audit(self.depts[dept], self.log, record_id):
            last = self.depts[dept].latest(record_id)["version"]
            self.copies[(dept, record_id)] = [self.bundle(dept, record_id, v) for v in range(1, last + 1)]

    def attack_delete(self, dept="RTI-PMC", record_id="RTI-PMC-001") -> list[dict]:
        if not self.depts[dept].latest(record_id):
            raise KeyError(record_id)
        self._keep_copy(dept, record_id)
        self.depts[dept].insider_delete(record_id)
        self.publish()
        return self.audit_alerts

    def attack_backdate(self, dept="REV-PUNE", days: int = 365) -> list[dict]:
        """An officer creates a record today but claims it is a year old."""
        with self.lock:
            n = self.log.size
            self.depts[dept].issue(f"712-BACKDATED-{n}", {"owner": "Corrupt Buyer", "village": "Demo Gaon",
                                   "survey_no": str(n), "area_are": 100, "synthetic": True},
                                   extra={"claimed_ms": int(time.time() * 1000) - days * 86_400_000})
        self.publish()
        return [a for a in self.monitors[1].alerts if a["kind"] == "BACKDATED"]

    def attack_stolen_key(self, officer="talathi_01") -> list[dict]:
        """A thief signs a fake record with a real officer's key and sends it straight to the log."""
        with self.lock:
            o, n = self.registry.officers[officer], self.log.size
            d = self.depts[o["dept"]]
            body = {"type": "record", "dept": d.code, "record_type": d.record_type, "record_id": f"FAKE-{n}",
                    "version": 1, "kind": "issue", "field_hashes": {"owner": "00" * 32}, "prev_leaf": None,
                    "reason": "new record", "issued_ms": int(time.time() * 1000)}
            self.log.append(self.registry.sign_entry(body, officer))
        self.publish()
        return [a for a in self.audit_alerts if a["kind"] == "KEY_MISUSE"]

    def attack_scam(self, buyer: str = "Corrupt Buyer", count: int = 4) -> list[dict]:
        """A Pune-style scam: two real officers sign several "typo fixes" that all move land to one buyer."""
        with self.lock:
            picks = [p["record_id"] for p in self.plots() if p["status"] == "green" and p["fields"]
                     and p["fields"].get("owner") != buyer][-count:]
            if len(picks) < patterns.LIMIT:
                raise ValueError("not enough untouched plots left: restart with --reset")
            for rid in picks:
                f = self.depts["REV-PUNE"].latest(rid)["fields"]
                self.correct("REV-PUNE", rid, dict(f, owner=buyer), "clerical typo fix u/s 155",
                             {"deed_no": "FAKE", "owner_otp": True, "second_officer": "tehsildar_02"})
        return [a for a in self.audit_alerts if a["kind"] == "FRAUD_PATTERN"]

    def attack_blind(self) -> dict:
        """"Break SaKSI": a random attack nobody is told about, until reveal_blind()."""
        rng = random.SystemRandom()
        kind = rng.choice(["edit", "delete", "backdate", "stolen_key"])
        dept = rng.choice(list(self.depts))
        ids = [x["record_id"] for x in self.depts[dept].all_latest() if x["kind"] != "revoke"]
        if kind in ("edit", "delete") and ids:
            rid = rng.choice(ids)
            if kind == "edit":
                field = rng.choice([f for f in self.depts[dept].latest(rid)["fields"] if f != "synthetic"])
                self.attack_insider_edit(dept, rid, field, "changed secretly")
            else:
                field = None
                self.attack_delete(dept, rid)
            self.secret_attack = {"attack": kind, "dept": dept, "record_id": rid, "field": field}
        elif kind == "stolen_key":
            officer = self.depts[dept].officer
            self.attack_stolen_key(officer)
            self.secret_attack = {"attack": kind, "dept": dept, "officer": officer}
        else:
            self.attack_backdate()
            self.secret_attack = {"attack": "backdate", "dept": "REV-PUNE"}
        return {"started": True}

    def reveal_blind(self) -> dict:
        return self.secret_attack or {"attack": None}

    def undo_attacks(self) -> list[dict]:
        """Repair every attacked row from the citizen's paper copy."""
        out = [self.repair(b) for versions in self.copies.values() for b in versions]
        self.copies.clear()
        return out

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
