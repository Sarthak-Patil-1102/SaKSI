"""SaKSI demo API (FastAPI). Run with:  python run_demo.py   then open http://127.0.0.1:8000"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import threading
import time

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from saksi import qr
from saksi.federation import Federation
from saksi.keys import KeyPair
from saksi.remote_witness import RemoteWitness
from saksi.system import STATE_B, SaksiSystem

app = FastAPI(title="SaKSI", description="Tamper-evident transparency log for government records")

DATA = os.environ.get("SAKSI_DATA") or None              # folder to save to; empty = memory only
REMOTE = [RemoteWitness(*w.split("=", 1)) for w in os.environ.get("SAKSI_WITNESSES", "").split(",") if w]
LOG_KEY = os.environ.get("SAKSI_LOG_KEY")
S = SaksiSystem(data_dir=DATA, plots=16, witnesses=REMOTE or None,
                log_key=KeyPair.from_private_b64("log", open(LOG_KEY).read()) if LOG_KEY else None)
B = SaksiSystem(seed=11, records_per_dept=2, data_dir=f"{DATA}/state-b" if DATA else None,
                origin="saksi.demo/state-b", depts=STATE_B)        # a second state with its own log and keys
S.others[B.log.origin] = B.trust
FED = Federation(S, B)                                    # the two states store each other's checkpoints
FED.tick()


@app.exception_handler(KeyError)
@app.exception_handler(TypeError)
def not_found(request: Request, e: Exception):
    return JSONResponse({"detail": "not found"}, status_code=404)


@app.exception_handler(ValueError)
def conflict(request: Request, e: ValueError):
    return JSONResponse({"detail": str(e)}, status_code=409)


@app.exception_handler(PermissionError)
def blocked(request: Request, e: PermissionError):
    return JSONResponse({"detail": str(e)}, status_code=403)


ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,39}")


def clean_id(x: str) -> str:
    if not ID.fullmatch(x):
        raise ValueError("an ID may use letters, numbers, - and _ only (at most 40)")
    return x


def clean_text(x, what: str, limit: int = 200) -> str:
    x = str(x).strip()
    if not x or len(x) > limit or any(ord(c) < 32 or 0xD800 <= ord(c) < 0xE000 for c in x):
        raise ValueError(f"{what} must be 1 to {limit} ordinary characters")
    return x


def clean_fields(dept: str, fields: dict) -> dict:
    """A record must have exactly its department's fields, with the right kind of value."""
    if dept not in S.depts:
        raise KeyError(dept)
    with S.lock:
        row = S.depts[dept].db.execute("SELECT fields FROM records WHERE kind='issue' LIMIT 1").fetchone()
    sample = json.loads(row[0]) if row else {**fields, "synthetic": True}
    given = {**fields, "synthetic": True}
    if set(given) != set(sample):
        raise ValueError(f"fields must be: {', '.join(k for k in sample if k != 'synthetic')}")
    out = {}
    for k, v in given.items():
        if k == "synthetic":
            out[k] = True
        elif isinstance(sample[k], int):
            if not isinstance(v, int) or isinstance(v, bool) or not 0 <= v <= 10 ** 9:
                raise ValueError(f"{k} must be a whole number")
            out[k] = v
        else:
            if not isinstance(v, str):
                raise ValueError(f"{k} must be text")
            out[k] = clean_text(v, k, 80)
    return out


def system_of(dept: str) -> SaksiSystem:
    return B if dept in B.depts else S


class IssueReq(BaseModel):
    dept: str
    record_id: str
    fields: dict


class CorrectReq(BaseModel):
    dept: str
    record_id: str
    fields: dict
    reason: str
    approvals: dict = {}


class RevokeReq(BaseModel):
    dept: str
    record_id: str
    reason: str
    second_officer: str | None = None


class BidReq(BaseModel):
    bidder_id: str
    amount: int
    nonce: str = ""


class OpenReq(BaseModel):
    dept: str
    record_id: str
    officer: str
    purpose: str = "counter service"


class RtiReq(BaseModel):
    office: str
    question: str


class VerifyReq(BaseModel):
    printed_fields: dict
    bundle: dict
    online: bool = True


@app.get("/api/state")
def state():
    with S.lock:
        cp = S.latest_cp.to_dict() if S.latest_cp else None
        return {
            "checkpoint": cp, "log_size": S.log.size, "frozen": S.frozen,
            "entries": S.log.entries(max(0, S.log.size - 15)),
            "witnesses": [{"name": w.name, "online": w.online,
                           "last_size": w.last.size if w.last else 0} for w in S.witnesses],
            "departments": {c: {"name": d.name, "records": d.all_latest()} for c, d in S.depts.items()},
            "alerts": S.alerts()[-30:],
            "notices": S.notices[-10:],
            "other_states": {c: {"name": d.name, "records": d.all_latest()} for c, d in B.depts.items()},
            "main_officers": {c: d.officer for c, d in S.depts.items()},
            "officers": [dict(v, key_id=k) for k, v in S.trust()["officers"].items()],
            "tenders": [S.tenders.status(t) for t in dict.fromkeys(
                e["body"]["tender_id"] for e in S.log.entries() if e["body"].get("type") == "tender_open")],
        }


@app.get("/api/trust")
def trust():
    return S.trust()


@app.post("/api/issue")
def issue(r: IssueReq):
    return S.issue(r.dept, clean_id(r.record_id), clean_fields(r.dept, r.fields))


@app.post("/api/correct")
def correct(r: CorrectReq):
    try:
        return S.correct(r.dept, r.record_id, clean_fields(r.dept, r.fields), clean_text(r.reason, "reason"),
                         r.approvals)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))


@app.get("/api/bundle/{dept}/{record_id}")
def bundle(dept: str, record_id: str):
    return system_of(dept).bundle(dept, record_id)


@app.get("/api/latest/{dept}/{record_id}")
def latest(dept: str, record_id: str):
    return {"version": system_of(dept).latest_version(dept, record_id)}


@app.post("/api/verify")
def verify(r: VerifyReq):
    try:
        return S.verify(r.printed_fields, r.bundle, r.online)
    except (KeyError, TypeError, AttributeError, IndexError):
        raise ValueError("not a SaKSI bundle")


@app.post("/api/attack/{kind}")
def attack(kind: str, body: dict | None = None):
    body = body or {}
    allowed = {"insider_edit": {"dept", "record_id", "field", "value"}, "delete": {"dept", "record_id"},
               "freeze": {"on"}, "witness": {"name", "online"}}.get(kind, set())
    if set(body) - allowed or any(not isinstance(v, (str, bool)) for v in body.values()):
        raise ValueError("unexpected input for this attack")
    if kind == "insider_edit":
        return S.attack_insider_edit(**body)
    if kind == "rewrite_history":
        return S.attack_rewrite_history()
    if kind == "split_view":
        return S.attack_split_view()
    if kind == "freeze":
        S.attack_freeze(body.get("on", True))
        return {"frozen": S.frozen}
    if kind == "witness":
        S.set_witness_online(body.get("name"), bool(body.get("online", False)))
        return {"ok": True}
    if kind == "delete":
        return S.attack_delete(**body)
    if kind == "backdate":
        return S.attack_backdate(**body)
    if kind == "stolen_key":
        return S.attack_stolen_key(**body)
    if kind == "scam":
        return S.attack_scam()
    if kind == "all_collude":
        return FED.attack_everyone_colludes()
    if kind == "blind":
        return S.attack_blind()
    if kind == "reveal":
        return S.reveal_blind()
    raise HTTPException(status_code=404, detail="unknown attack")


# ---- records: more actions and proofs ------------------------------------
@app.post("/api/revoke")
def revoke(r: RevokeReq):
    return S.revoke(r.dept, r.record_id, clean_text(r.reason, "reason"), r.second_officer)


@app.get("/api/history/{dept}/{record_id}")
def history(dept: str, record_id: str):
    return system_of(dept).history(dept, record_id)


@app.get("/api/lookup/{dept}/{record_id}")
def lookup(dept: str, record_id: str):
    """Proof of the latest version, or proof that the record does not exist."""
    return system_of(dept).lookup(dept, record_id)


@app.get("/api/qr/record/{dept}/{record_id}.svg")
def qr_record(dept: str, record_id: str):
    return Response(qr.svg(qr.pack(system_of(dept).bundle(dept, record_id))), media_type="image/svg+xml")


@app.get("/api/qr/{what}.svg")
def qr_list(what: str):
    if what == "keys":
        text = qr.pack_json("SKT1:", {k: v for k, v in S.trust().items() if k != "others"})
    elif what == "checkpoint":
        text = qr.pack_json("SKC1:", S.latest_cp.to_dict())
    elif what == "forged" and getattr(S, "forged_cp", None):
        text = qr.pack_json("SKC1:", S.forged_cp.to_dict())
    else:
        raise KeyError(what)
    return Response(qr.svg(text), media_type="image/svg+xml")


@app.get("/api/share/{dept}/{record_id}")
def share(dept: str, record_id: str, show: str):
    return system_of(dept).share(dept, record_id, [x for x in show.split(",") if x])


@app.get("/api/qr/share/{dept}/{record_id}.svg")
def qr_share(dept: str, record_id: str, show: str):
    return Response(qr.svg(qr.pack(share(dept, record_id, show))), media_type="image/svg+xml")


@app.get("/api/qr/receipt/{app_id}.svg")
def qr_receipt(app_id: str):
    return Response(qr.svg(qr.pack_json("SKR1:", rti_receipt(app_id))), media_type="image/svg+xml")


# ---- village map, time machine, who looked, fraud patterns, states ----------
@app.get("/api/plots")
def plots():
    return S.plots()


@app.get("/api/timeline/{dept}/{record_id}")
def timeline(dept: str, record_id: str):
    return system_of(dept).timeline(dept, record_id)


@app.get("/api/flags/{dept}/{record_id}")
def flags(dept: str, record_id: str):
    return {"flags": system_of(dept).flags(dept, record_id)}


@app.post("/api/open")
def open_record(r: OpenReq):
    return system_of(r.dept).open_record(r.dept, r.record_id, r.officer, clean_text(r.purpose, "purpose", 80))


@app.get("/api/access/{dept}/{record_id}")
def access(dept: str, record_id: str):
    return system_of(dept).accesses(dept, record_id)


@app.get("/api/patterns")
def fraud_patterns():
    return S.patterns()


@app.get("/api/states")
def states():
    return FED.status()


@app.get("/api/evidence/{dept}/{record_id}.zip")
def evidence_pack(dept: str, record_id: str):
    return Response(system_of(dept).evidence_pack(dept, record_id), media_type="application/zip",
                    headers={"Content-Disposition": 'attachment; filename="saksi-evidence.zip"'})


@app.get("/api/credential/{dept}/{record_id}")
def credential(dept: str, record_id: str):
    return system_of(dept).credential(dept, record_id)


@app.get("/api/did/{dept}")
def did(dept: str):
    return system_of(dept).did_document(dept)


# ---- checkpoints and gossip ----------------------------------------------
@app.get("/api/checkpoint.txt")
def checkpoint_note():
    return PlainTextResponse(S.checkpoint_note())


@app.get("/api/consistency")
def consistency(old: int, new: int):
    with S.lock:
        if not 0 < old <= new <= S.log.size:
            raise ValueError("sizes out of range")
        return {"proof": S.log.consistency_proof(old, new)}


@app.post("/api/gossip")
def gossip(cp: dict):
    try:
        return S.share_checkpoint(cp)
    except (KeyError, TypeError, AttributeError):
        raise ValueError("not a checkpoint")


# ---- officer keys, RTI, tenders ------------------------------------------
@app.post("/api/keys/{action}/{officer}")
def keys(action: str, officer: str):
    if action == "contain":
        return S.contain(officer)
    if action not in ("rotate", "revoke"):
        raise KeyError(action)
    return S.key_action(action, officer)


@app.get("/api/keys/report/{officer}")
def key_report(officer: str):
    return S.key_report(officer)


@app.get("/api/rti")
def rti():
    with S.lock:
        return S.rti.report()


@app.post("/api/rti/apply")
def rti_apply(r: RtiReq):
    office, question = clean_text(r.office, "office", 60), clean_text(r.question, "question", 200)
    with S.lock:
        app_id = S.rti.next_id()
        S.rti.receive(app_id, office, question, dt.date.today())
        S.publish()
    return {"app_id": app_id}


@app.post("/api/rti/{app_id}/reply")
def rti_reply(app_id: str, body: dict):
    with S.lock:
        S.rti.reply(app_id, clean_text(body.get("text", ""), "reply", 500), dt.date.today())
        S.publish()
    return S.rti.status(app_id)


@app.get("/api/rti/{app_id}/receipt")
def rti_receipt(app_id: str):
    with S.lock:
        return S.rti.receipt(app_id, S.latest_cp)


@app.get("/api/rti/{app_id}/status")
def rti_status(app_id: str):
    with S.lock:
        return S.rti.status(app_id)


@app.get("/api/rti/{app_id}/appeal.txt")
def appeal(app_id: str):
    with S.lock:
        return PlainTextResponse(S.rti.appeal_draft(app_id))


@app.post("/api/tender/{tender_id}/open")
def tender_open(tender_id: str, body: dict):
    with S.lock:
        S.tenders.open(clean_id(tender_id), clean_text(body.get("work", "Demo work"), "work"))
        S.publish()
    with S.lock:
        return S.tenders.status(tender_id)


@app.post("/api/tender/{tender_id}/close")
def tender_close(tender_id: str):
    with S.lock:
        S.tenders.close(tender_id)
        S.publish()
    with S.lock:
        return S.tenders.status(tender_id)


@app.post("/api/tender/{tender_id}/bid")
def tender_bid(tender_id: str, r: BidReq):
    """Demo shortcut: the nonce is made here. A real bidder makes the sealed hash on their own computer."""
    clean_id(r.bidder_id)
    if not 0 < r.amount <= 10 ** 9:
        raise ValueError("the bid must be a positive amount")
    with S.lock:
        nonce = S.tenders.bid(tender_id, r.bidder_id, r.amount)
        S.publish()
    return {"nonce": nonce}


@app.post("/api/tender/{tender_id}/reveal")
def tender_reveal(tender_id: str, r: BidReq):
    with S.lock:
        if not 0 < r.amount <= 10 ** 9 or len(r.nonce) > 64:
            raise ValueError("the bid must be a positive amount")
        ok = S.tenders.reveal(tender_id, r.bidder_id, r.amount, r.nonce)
        S.publish()
    return {"matches": ok}


@app.post("/api/repair")
def repair():
    return S.undo_attacks()


@app.get("/")
def home():
    return FileResponse("web/index.html")


app.mount("/", StaticFiles(directory="web"), name="web")
S.start_ticker(2.0)
B.start_ticker(2.0)


def states_ticker():
    while True:
        time.sleep(2.0)
        FED.tick()


threading.Thread(target=states_ticker, daemon=True).start()
