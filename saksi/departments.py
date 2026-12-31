"""Mock government departments with their own (editable!) databases.

A department keeps its normal database exactly as today. SaKSI only adds an adapter:
every issue / correction / revocation is ALSO written to the transparency log.
All data is SYNTHETIC: generated names and villages, never real people.
"""
from __future__ import annotations

import json
import random
import sqlite3
import time

from .records import new_salts, field_hashes

DEPT_SCHEMA = """
CREATE TABLE IF NOT EXISTS records (
  record_id TEXT, version INTEGER, kind TEXT, fields TEXT, salts TEXT, log_index INTEGER,
  PRIMARY KEY (record_id, version)
);
CREATE TABLE IF NOT EXISTS issuance_ledger (log_index INTEGER PRIMARY KEY, record_id TEXT, version INTEGER);
CREATE TRIGGER IF NOT EXISTS ledger_no_update BEFORE UPDATE ON issuance_ledger
BEGIN SELECT RAISE(ABORT, 'issuance ledger is append-only'); END;
CREATE TRIGGER IF NOT EXISTS ledger_no_delete BEFORE DELETE ON issuance_ledger
BEGIN SELECT RAISE(ABORT, 'issuance ledger is append-only'); END;
"""

FIRST = ["Asha", "Ravi", "Meera", "Sanjay", "Pooja", "Vikas", "Sunita", "Rahul", "Kavita", "Amol"]
LAST = ["Patil", "Shinde", "Kulkarni", "Jadhav", "Deshmukh", "Pawar", "More", "Gaikwad"]
VILLAGES = ["Demo Gaon", "Sample Wadi", "Test Nagar", "Udaharan Pur"]
UNIS = ["Imaginary Institute of Technology", "Fictional State University"]


class Department:
    def __init__(self, code: str, name: str, record_type: str, append_fn, officer: str,
                 path: str = ":memory:", registry=None) -> None:
        """append_fn(body: dict) -> log index. Usually TransparencyLog.append."""
        self.code, self.name, self.record_type = code, name, record_type
        self.append_fn = append_fn
        self.officer = officer
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.executescript(DEPT_SCHEMA)
        self.checker = None          # optional change-check hook: checker(old_fields, new_fields, kind) -> dict
        self.registry = registry     # officer keys; when set, every entry is signed
        self.guard = None            # optional hook: guard(record_id) raises if the DB copy was tampered with

    # ---- helpers -------------------------------------------------------
    def latest(self, record_id: str) -> dict | None:
        row = self.db.execute(
            "SELECT version, kind, fields, salts, log_index FROM records WHERE record_id=? "
            "ORDER BY version DESC LIMIT 1", (record_id,)).fetchone()
        if not row:
            return None
        v, kind, f, s, li = row
        return {"record_id": record_id, "version": v, "kind": kind,
                "fields": json.loads(f), "salts": json.loads(s), "log_index": li}

    def all_latest(self) -> list[dict]:
        ids = [r for (r,) in self.db.execute("SELECT DISTINCT record_id FROM records")]
        return [self.latest(i) for i in ids]

    def all_rows(self) -> list[dict]:
        """Every version of every record (the auditor checks them all, not only the latest)."""
        rows = self.db.execute("SELECT record_id, version, kind, fields, salts, log_index FROM records "
                               "ORDER BY record_id, version")
        return [{"record_id": r, "version": v, "kind": k, "fields": json.loads(f), "salts": json.loads(s),
                 "log_index": i} for r, v, k, f, s, i in rows]

    def ledger(self) -> set[int]:
        """Log positions this department knows it created."""
        return {i for (i,) in self.db.execute("SELECT log_index FROM issuance_ledger")}

    def append_signed(self, body: dict, second: str | None = None) -> int:
        if self.registry:
            self.registry.sign_entry(body, self.officer, second)
        return self.append_fn(body)

    def _log(self, record_id, version, kind, fields, salts, prev_leaf, reason, extra=None, second=None) -> int:
        body = {
            "type": "record", "dept": self.code, "record_type": self.record_type,
            "record_id": record_id, "version": version, "kind": kind,
            "field_hashes": field_hashes(fields, salts),     # hashes only, no personal data
            "prev_leaf": prev_leaf, "officer": self.officer, "reason": reason,
            "issued_ms": int(time.time() * 1000),
        }
        if extra:
            body.update(extra)
        idx = self.append_signed(body, second)
        self.db.execute("INSERT INTO issuance_ledger VALUES (?,?,?)", (idx, record_id, version))
        return idx

    # ---- the three actions --------------------------------------------
    def issue(self, record_id: str, fields: dict, extra: dict | None = None) -> dict:
        if self.latest(record_id):
            raise ValueError(f"{record_id} already exists: file a correction instead")
        salts = new_salts(fields)
        idx = self._log(record_id, 1, "issue", fields, salts, None, "new record", extra)
        self.db.execute("INSERT INTO records VALUES (?,?,?,?,?,?)",
                        (record_id, 1, "issue", json.dumps(fields, ensure_ascii=False), json.dumps(salts), idx))
        self.db.commit()
        return self.latest(record_id)

    def correct(self, record_id: str, new_fields: dict, reason: str, kind: str = "correct",
                prev_leaf: str | None = None, approvals: dict | None = None,
                more: dict | None = None) -> dict:
        """File a correction as a NEW linked version (v2, v3...). Never overwrites."""
        old = self.latest(record_id)
        if old is None:
            raise KeyError(record_id)
        if self.guard:
            self.guard(record_id)
        if old["kind"] == "revoke":
            raise PermissionError(f"{record_id} is revoked and cannot be changed")
        extra, second = dict(more or {}), (approvals or {}).get("second_officer")
        if self.checker and kind != "revoke":
            result = self.checker(old["fields"], new_fields, reason, approvals or {})
            extra["change_check"] = result
            if not result["allowed"]:
                raise PermissionError(result["explanation"])
        if self.registry and second:
            o = self.registry.officers.get(second)
            if not o or o["dept"] != self.code or second == self.officer:
                raise PermissionError(f"second officer '{second}' is not another registered officer of {self.code}")
        if approvals:
            extra["approvals"] = {"deed": bool(approvals.get("deed_no")), "owner_otp": bool(approvals.get("owner_otp"))}
        salts = new_salts(new_fields)
        idx = self._log(record_id, old["version"] + 1, kind, new_fields, salts, prev_leaf, reason, extra,
                        second if self.registry else None)
        self.db.execute("INSERT INTO records VALUES (?,?,?,?,?,?)",
                        (record_id, old["version"] + 1, kind,
                         json.dumps(new_fields, ensure_ascii=False), json.dumps(salts), idx))
        self.db.commit()
        return self.latest(record_id)

    def revoke(self, record_id: str, reason: str, prev_leaf: str | None = None, second: str | None = None) -> dict:
        """Cancel a record: a new linked entry of kind "revoke". The history stays."""
        old = self.latest(record_id)
        if old is None:
            raise KeyError(record_id)
        return self.correct(record_id, old["fields"], reason, kind="revoke", prev_leaf=prev_leaf,
                            approvals={"second_officer": second} if second else None)

    # ---- the ATTACK (demo only) ---------------------------------------
    def insider_delete(self, record_id: str, version: int | None = None) -> None:
        """An insider deletes a record (or only its newest version) from the department database."""
        sql, args = "DELETE FROM records WHERE record_id=?", [record_id]
        if version is not None:
            sql, args = sql + " AND version=?", args + [version]
        self.db.execute(sql, args)
        self.db.commit()

    def insider_edit(self, record_id: str, field: str, value) -> None:
        """An insider silently edits the department database, bypassing SaKSI."""
        rec = self.latest(record_id)
        rec["fields"][field] = value
        self.db.execute("UPDATE records SET fields=? WHERE record_id=? AND version=?",
                        (json.dumps(rec["fields"], ensure_ascii=False), record_id, rec["version"]))
        self.db.commit()


# ---- synthetic data generators (fixed seed, fully fake) ----------------
MARATHI = ["आशा पाटील", "विठ्ठल शिंदे", "सुनीता कुलकर्णी", "गणेश जाधव", "ज्ञानेश्वर मोरे"]


def fake_712(rng: random.Random, n: int) -> dict:
    owner = f"{rng.choice(FIRST)} {rng.choice(LAST)}"
    if n % 4 == 3:                               # every 4th record is in Devanagari
        owner = MARATHI[n // 4 % len(MARATHI)]
    return {"owner": owner, "village": rng.choice(VILLAGES),
            "survey_no": str(100 + n), "area_are": rng.randint(20, 400), "synthetic": True}


def fake_degree(rng: random.Random, n: int) -> dict:
    return {"student": f"{rng.choice(FIRST)} {rng.choice(LAST)}", "university": rng.choice(UNIS),
            "degree": "B.Tech (CSE)", "year": rng.choice([2024, 2025, 2026]),
            "cgpa_x100": rng.randint(600, 980), "synthetic": True}


def fake_rti(rng: random.Random, n: int) -> dict:
    return {"applicant": f"{rng.choice(FIRST)} {rng.choice(LAST)}", "office": "Demo Municipal Office",
            "filed_on": f"2026-12-{rng.randint(1, 28):02d}", "status": "reply sent", "synthetic": True}


def fake_licence(rng: random.Random, n: int) -> dict:
    return {"holder": f"{rng.choice(FIRST)} {rng.choice(LAST)}",
            "licence_type": rng.choice(["Food stall", "Pharmacy", "Clinic", "Blood bank"]),
            "ward": f"Demo Ward {rng.randint(1, 9)}", "valid_till": f"{rng.randint(2027, 2030)}-03-31",
            "synthetic": True}


def fake_tender(rng: random.Random, n: int) -> dict:
    return {"work": rng.choice(["Road repair", "School building", "Water pipeline", "Street lights"]),
            "ward": f"Demo Ward {rng.randint(1, 9)}", "awarded_to": f"Sample Contractor {rng.randint(1, 20)}",
            "amount_lakh": rng.randint(10, 500), "synthetic": True}
