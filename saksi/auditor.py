"""Auditor: compares the department's database with the log.

It re-hashes every record in the department DB and checks it against the field hashes
that were logged. A silent database edit (the Pune-style insider attack) shows up as a
mismatch, and we can say exactly WHICH field changed, without revealing its value.
"""
from __future__ import annotations

from .records import field_hashes, changed_fields


def audit(dept, log) -> list[dict]:
    alerts = []
    for rec in dept.all_latest():
        logged = log.entry(rec["log_index"])
        now = field_hashes(rec["fields"], rec["salts"])
        diff = changed_fields(logged["field_hashes"], now)
        if diff:
            alerts.append({
                "kind": "DB_TAMPERED", "dept": dept.code, "record_id": rec["record_id"],
                "version": rec["version"], "log_index": rec["log_index"], "fields": diff,
                "detail": f"{rec['record_id']} v{rec['version']}: field(s) {', '.join(diff)} "
                          f"no longer match log entry #{rec['log_index']}",
            })
    return alerts
