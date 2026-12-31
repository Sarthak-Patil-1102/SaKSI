"""Auditor: compares the department's database with the log.

It re-hashes every record in the department DB and checks it against the field hashes
that were logged. A silent database edit (the Pune-style insider attack) shows up as a
mismatch, and we can say exactly WHICH field changed, without revealing its value.
"""
from __future__ import annotations

from .records import field_hash, changed_fields


def audit(dept, log, record_id: str | None = None, disowned: set = frozenset()) -> list[dict]:
    """Compare every version in the department DB with the log, in both directions.

    The log position comes from the LOG, never from the DB row, because an insider could edit that too.
    Alerts: DB_TAMPERED (edited), RECORD_DELETED (logged but gone from the DB), NOT_IN_LOG (added without
    logging) and KEY_MISUSE (in the log, but the department never issued it: a stolen signing key).
    """
    alerts = []
    ours, ledger, logged_at = [], dept.ledger(), {}
    for e in log.entries():
        b = e["body"]
        if b.get("type") == "record" and b.get("dept") == dept.code and record_id in (None, b["record_id"]):
            ours.append((e["index"], b))
            if e["index"] in ledger:
                logged_at[(b["record_id"], b["version"])] = e["index"]
    in_db = set()
    for rec in dept.all_rows():
        if record_id not in (None, rec["record_id"]):
            continue
        key = (rec["record_id"], rec["version"])
        in_db.add(key)
        if key not in logged_at:
            alerts.append({"kind": "NOT_IN_LOG", "dept": dept.code, "record_id": key[0], "version": key[1],
                           "detail": f"{key[0]} v{key[1]} is in the database but was never logged"})
            continue
        rec["log_index"] = logged_at[key]
        logged = log.entry(rec["log_index"])
        now = {k: field_hash(k, v, rec["salts"].get(k, "")) for k, v in rec["fields"].items()}
        diff = changed_fields(logged["field_hashes"], now)
        if diff:
            alerts.append({
                "kind": "DB_TAMPERED", "dept": dept.code, "record_id": rec["record_id"],
                "version": rec["version"], "log_index": rec["log_index"], "fields": diff,
                "detail": f"{rec['record_id']} v{rec['version']}: field(s) {', '.join(diff)} "
                          f"no longer match log entry #{rec['log_index']}",
            })
    for idx, b in ours:
        key, name = (b["record_id"], b["version"]), f"{b['record_id']} v{b['version']}"
        if idx in disowned:
            continue                             # already dealt with, in public, after a key was stolen
        if idx not in ledger:
            alerts.append({"kind": "KEY_MISUSE", "dept": dept.code, "record_id": key[0], "version": key[1],
                           "log_index": idx, "detail": f"log entry #{idx} ({name}) is signed with a {dept.code} key "
                                                       f"but the department never issued it"})
        elif key not in in_db:
            alerts.append({"kind": "RECORD_DELETED", "dept": dept.code, "record_id": key[0], "version": key[1],
                           "log_index": idx, "detail": f"{name} is in the log (entry #{idx}) but was deleted "
                                                       f"from the database"})
    return alerts
