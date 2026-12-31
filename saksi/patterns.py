"""Fraud patterns: links risky changes by officer, buyer and record, to show a scam as one web.

This is an AUDITOR's view. Buyer names come from the department databases, never from the public log.
Simple, explainable counting rules. A finding is a reason to look, not proof of a crime.
"""
from __future__ import annotations

from collections import defaultdict

from .change_check import IDENTITY_FIELDS

LIMIT = 3


def find(depts: dict, entries: list[dict]) -> dict:
    links, blocked = [], defaultdict(set)
    by_index = {e["index"]: e["body"] for e in entries}
    for b in by_index.values():
        if b.get("type") == "blocked_change":
            blocked[(b["dept"], b.get("officer", ""))].add(b["record_id"])
    for code, d in depts.items():
        for row in d.all_rows():
            body = by_index.get(row["log_index"], {})
            cc = body.get("change_check") or {}
            field = next((f for f in cc.get("changed_fields", []) if f in IDENTITY_FIELDS), None)
            if row["version"] < 2 or not field or body.get("legacy_import") or cc.get("category") == "typo":
                continue
            links.append({"dept": code, "record_id": row["record_id"], "officer": body.get("officer", ""),
                          "second": body.get("second_officer"), "buyer": str(row["fields"].get(field, "")).strip(),
                          "risk": cc.get("risk", "LOW"), "time_ms": body.get("issued_ms", 0),
                          "index": row["log_index"]})
    findings, buyers, officers, pairs = [], defaultdict(set), defaultdict(set), defaultdict(set)
    for x in links:
        buyers[(x["dept"], " ".join(x["buyer"].lower().split()))].add(x["record_id"])
        if x["risk"] == "HIGH":
            officers[(x["dept"], x["officer"])].add(x["record_id"])
            if x["second"]:
                pairs[(x["dept"], x["officer"], x["second"])].add(x["record_id"])
    names = {(x["dept"], " ".join(x["buyer"].lower().split())): x["buyer"] for x in links}

    def add(rule, dept, records, text):
        findings.append({"rule": rule, "dept": dept, "records": sorted(records), "text": text})
    for k, r in buyers.items():
        if len(r) >= LIMIT:
            add("same_buyer", k[0], r, f"{names[k]} received {len(r)} records")
    for k, r in officers.items():
        if len(r) >= LIMIT:
            add("same_officer", k[0], r, f"{k[1]} filed {len(r)} high-risk changes")
    for k, r in pairs.items():
        if len(r) >= LIMIT:
            add("same_pair", k[0], r, f"{k[1]} and {k[2]} approved {len(r)} high-risk changes together")
    for k, r in blocked.items():
        if len(r) >= LIMIT:
            add("many_blocked", k[0], r, f"{k[1]} had changes to {len(r)} records blocked")
    return {"links": links, "findings": findings}
