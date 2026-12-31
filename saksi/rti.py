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
        dept.db.execute("CREATE TABLE IF NOT EXISTS rti_questions (app_id TEXT PRIMARY KEY, question TEXT, salt TEXT)")

    def _entries(self, kind: str) -> dict:
        return {e["body"]["app_id"]: dict(e["body"], index=e["index"]) for e in self.log.entries()
                if e["body"].get("type") == kind}

    def receive(self, app_id: str, office: str, question: str, received_on: str | dt.date) -> int:
        if app_id in self._entries("rti_application"):
            raise ValueError(f"{app_id} already exists")
        day, salt = _day(received_on), secrets.token_hex(16)
        self.dept.db.execute("INSERT OR REPLACE INTO rti_questions VALUES (?,?,?)", (app_id, question, salt))
        self.dept.db.commit()
        return self.dept.append_signed({
            "type": "rti_application", "dept": self.dept.code, "app_id": app_id, "office": office,
            "question_hash": field_hash("question", question, salt),
            "received_on": day.isoformat(), "due_on": (day + dt.timedelta(days=REPLY_DAYS)).isoformat()})

    def next_id(self) -> str:
        used = [int(a[4:]) for a in self._entries("rti_application") if a.startswith("APP-") and a[4:].isdigit()]
        return f"APP-{max(used, default=0) + 1:03d}"

    def receipt(self, app_id: str, checkpoint) -> dict:
        """What the applicant takes home: proof that the office received this exact question on this date."""
        app = self._entries("rti_application").get(app_id)
        row = self.dept.db.execute("SELECT question, salt FROM rti_questions WHERE app_id=?", (app_id,)).fetchone()
        if not app or not row:
            raise KeyError(app_id)
        idx = app.pop("index")
        if not checkpoint or idx >= checkpoint.size:
            raise ValueError("not in a co-signed checkpoint yet")
        cp = checkpoint.to_dict()
        cp["witness_sigs"] = {n: cp["witness_sigs"][n] for n in sorted(cp["witness_sigs"])[:2]}
        return {"entry": app, "index": idx, "question": row[0], "salt": row[1],
                "proof": self.log.inclusion_proof(idx, checkpoint.size), "checkpoint": cp}

    def status(self, app_id: str) -> dict:
        app, ans = self._entries("rti_application").get(app_id), self._entries("rti_answer").get(app_id)
        if not app:
            raise KeyError(app_id)
        return {"app_id": app_id, "due_on": app["due_on"], "replied_on": ans["replied_on"] if ans else None}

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
