"""RTI tracking: applications are logged when they ARRIVE, so a missing reply is a public fact.

The report card is computed only from the public log, so anyone can recompute it.
The log never holds the applicant's name or question, only a salted hash.
"""
from __future__ import annotations

import datetime as dt
import secrets

from .records import field_hash

REPLY_DAYS = 30            # RTI Act 2005, section 7(1)


def _day(s) -> dt.date:
    return s if isinstance(s, dt.date) else dt.date.fromisoformat(s)


class RtiDesk:
    def __init__(self, dept, log) -> None:
        self.dept, self.log = dept, log

    def _entries(self, kind: str) -> dict:
        return {e["body"]["app_id"]: dict(e["body"], index=e["index"]) for e in self.log.entries()
                if e["body"].get("type") == kind}

    def receive(self, app_id: str, office: str, question: str, received_on: str | dt.date) -> int:
        if app_id in self._entries("rti_application"):
            raise ValueError(f"{app_id} already exists")
        day = _day(received_on)
        return self.dept.append_signed({
            "type": "rti_application", "dept": self.dept.code, "app_id": app_id, "office": office,
            "question_hash": field_hash("question", question, secrets.token_hex(16)),
            "received_on": day.isoformat(), "due_on": (day + dt.timedelta(days=REPLY_DAYS)).isoformat()})

    def reply(self, app_id: str, text: str, replied_on: str | dt.date) -> int:
        app = self._entries("rti_application").get(app_id)
        if not app:
            raise KeyError(app_id)
        if app_id in self._entries("rti_answer"):
            raise ValueError(f"{app_id} already has a reply")
        return self.dept.append_signed({
            "type": "rti_answer", "dept": self.dept.code, "app_id": app_id, "office": app["office"],
            "reply_hash": field_hash("reply", text, secrets.token_hex(16)), "replied_on": _day(replied_on).isoformat()})

    def report(self, today: str | dt.date | None = None) -> dict:
        today = _day(today or dt.date.today())
        answers, offices, overdue = self._entries("rti_answer"), {}, []
        for app_id, a in self._entries("rti_application").items():
            o = offices.setdefault(a["office"], {"received": 0, "on_time": 0, "late": 0, "pending": 0, "overdue": 0})
            o["received"] += 1
            due, ans = _day(a["due_on"]), answers.get(app_id)
            if ans:
                o["on_time" if _day(ans["replied_on"]) <= due else "late"] += 1
            elif today > due:
                o["overdue"] += 1
                overdue.append({"app_id": app_id, "office": a["office"], "received_on": a["received_on"],
                                "due_on": a["due_on"], "days_overdue": (today - due).days, "log_index": a["index"]})
            else:
                o["pending"] += 1
        for o in offices.values():
            decided = o["on_time"] + o["late"] + o["overdue"]
            o["on_time_percent"] = round(100 * o["on_time"] / decided) if decided else None
        return {"as_of": today.isoformat(), "offices": offices,
                "overdue": sorted(overdue, key=lambda x: -x["days_overdue"])}

    def appeal_draft(self, app_id: str, today: str | dt.date | None = None) -> str:
        row = next((o for o in self.report(today)["overdue"] if o["app_id"] == app_id), None)
        if not row:
            raise ValueError(f"{app_id} is not overdue")
        return (f"DRAFT - FIRST APPEAL (Right to Information Act 2005, section 19(1))\n"
                f"SYNTHETIC DEMO. Check every detail before sending. This is not legal advice.\n\n"
                f"To: The First Appellate Authority, {row['office']}\n"
                f"From: [your name and address]\n\n"
                f"Application: {app_id}\nReceived by the office: {row['received_on']}\n"
                f"Reply was due by: {row['due_on']} (30 days, section 7(1))\n"
                f"Days overdue: {row['days_overdue']}\n\n"
                f"No reply has been logged. Under section 7(2) this is a deemed refusal. I request that the\n"
                f"information be provided free of charge, as section 7(6) allows when the time limit is missed.\n\n"
                f"Proof of receipt: SaKSI log entry #{row['log_index']}.\n\nDate: [date]    Signature: [signature]\n")
