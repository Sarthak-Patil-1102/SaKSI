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
"""

FIRST = ["Asha", "Ravi", "Meera", "Sanjay", "Pooja", "Vikas", "Sunita", "Rahul", "Kavita", "Amol"]
LAST = ["Patil", "Shinde", "Kulkarni", "Jadhav", "Deshmukh", "Pawar", "More", "Gaikwad"]
VILLAGES = ["Demo Gaon", "Sample Wadi", "Test Nagar", "Udaharan Pur"]
UNIS = ["Imaginary Institute of Technology", "Fictional State University"]


class Department:
    def __init__(self, code: str, name: str, record_type: str, append_fn, officer: str) -> None:
        """append_fn(body: dict) -> log index. Usually TransparencyLog.append."""
        self.code, self.name, self.record_type = code, name, record_type
        self.append_fn = append_fn
        self.officer = officer
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.db.executescript(DEPT_SCHEMA)
        self.checker = None          # optional change-check hook: checker(old_fields, new_fields, kind) -> dict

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

    def _log(self, record_id, version, kind, fields, salts, prev_leaf, reason, extra=None) -> int:
        body = {
            "type": "record", "dept": self.code, "record_type": self.record_type,
            "record_id": record_id, "version": version, "kind": kind,
            "field_hashes": field_hashes(fields, salts),     # hashes only, no personal data
            "prev_leaf": prev_leaf, "officer": self.officer, "reason": reason,
            "issued_ms": int(time.time() * 1000),
        }
        if extra:
            body.update(extra)
        return self.append_fn(body)

    # ---- the three actions --------------------------------------------
    def issue(self, record_id: str, fields: dict) -> dict:
        salts = new_salts(fields)
        idx = self._log(record_id, 1, "issue", fields, salts, None, "new record")
        self.db.execute("INSERT INTO records VALUES (?,?,?,?,?,?)",
                        (record_id, 1, "issue", json.dumps(fields, ensure_ascii=False), json.dumps(salts), idx))
        self.db.commit()
        return self.latest(record_id)

    def correct(self, record_id: str, new_fields: dict, reason: str, kind: str = "correct",
                prev_leaf: str | None = None, approvals: dict | None = None) -> dict:
        """File a correction as a NEW linked version (v2, v3...). Never overwrites."""
        old = self.latest(record_id)
        if old is None:
            raise KeyError(record_id)
        extra = {}
        if self.checker:
            result = self.checker(old["fields"], new_fields, reason, approvals or {})
            extra["change_check"] = result
            if not result["allowed"]:
                raise PermissionError(result["explanation"])
        salts = new_salts(new_fields)
        idx = self._log(record_id, old["version"] + 1, kind, new_fields, salts, prev_leaf, reason, extra)
        self.db.execute("INSERT INTO records VALUES (?,?,?,?,?,?)",
                        (record_id, old["version"] + 1, kind,
                         json.dumps(new_fields, ensure_ascii=False), json.dumps(salts), idx))
        self.db.commit()
        return self.latest(record_id)

    # ---- the ATTACK (demo only) ---------------------------------------
    def insider_edit(self, record_id: str, field: str, value) -> None:
        """An insider silently edits the department database, bypassing SaKSI."""
        rec = self.latest(record_id)
        rec["fields"][field] = value
        self.db.execute("UPDATE records SET fields=? WHERE record_id=? AND version=?",
                        (json.dumps(rec["fields"], ensure_ascii=False), record_id, rec["version"]))
        self.db.commit()


# ---- synthetic data generators (fixed seed, fully fake) ----------------
def fake_712(rng: random.Random, n: int) -> dict:
    return {"owner": f"{rng.choice(FIRST)} {rng.choice(LAST)}", "village": rng.choice(VILLAGES),
            "survey_no": str(100 + n), "area_are": rng.randint(20, 400), "synthetic": True}


def fake_degree(rng: random.Random, n: int) -> dict:
    return {"student": f"{rng.choice(FIRST)} {rng.choice(LAST)}", "university": rng.choice(UNIS),
            "degree": "B.Tech (CSE)", "year": rng.choice([2024, 2025, 2026]),
            "cgpa_x100": rng.randint(600, 980), "synthetic": True}


def fake_rti(rng: random.Random, n: int) -> dict:
    return {"applicant": f"{rng.choice(FIRST)} {rng.choice(LAST)}", "office": "Demo Municipal Office",
            "filed_on": f"2026-12-{rng.randint(1, 28):02d}", "status": "reply sent", "synthetic": True}
