"""SaKSI demo API (FastAPI). Run with:  python run_demo.py   then open http://127.0.0.1:8000"""
from __future__ import annotations

import os

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from saksi import qr
from saksi.keys import KeyPair
from saksi.remote_witness import RemoteWitness
from saksi.system import STATE_B, SaksiSystem

app = FastAPI(title="SaKSI", description="Tamper-evident transparency log for government records")

DATA = os.environ.get("SAKSI_DATA") or None              # folder to save to; empty = memory only
REMOTE = [RemoteWitness(*w.split("=", 1)) for w in os.environ.get("SAKSI_WITNESSES", "").split(",") if w]
LOG_KEY = os.environ.get("SAKSI_LOG_KEY")
S = SaksiSystem(data_dir=DATA, witnesses=REMOTE or None,
                log_key=KeyPair.from_private_b64("log", open(LOG_KEY).read()) if LOG_KEY else None)
B = SaksiSystem(seed=11, records_per_dept=2, data_dir=f"{DATA}/state-b" if DATA else None,
                origin="saksi.demo/state-b", depts=STATE_B)        # a second state with its own log and keys
S.others[B.log.origin] = B.trust()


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
            "officers": [dict(v, key_id=k) for k, v in S.trust()["officers"].items()],
            "tenders": [S.tenders.status(t) for t in dict.fromkeys(
                e["body"]["tender_id"] for e in S.log.entries() if e["body"].get("type") == "tender_open")],
        }


@app.get("/api/trust")
def trust():
    return S.trust()


@app.post("/api/issue")
def issue(r: IssueReq):
    return S.issue(r.dept, r.record_id, r.fields)


@app.post("/api/correct")
def correct(r: CorrectReq):
    try:
        return S.correct(r.dept, r.record_id, r.fields, r.reason, r.approvals)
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
    return S.verify(r.printed_fields, r.bundle, r.online)


@app.post("/api/attack/{kind}")
def attack(kind: str, body: dict | None = None):
    body = body or {}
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
        S.set_witness_online(body["name"], body.get("online", False))
        return {"ok": True}
    if kind == "delete":
        return S.attack_delete(**body)
    if kind == "backdate":
        return S.attack_backdate(**body)
    if kind == "stolen_key":
        return S.attack_stolen_key(**body)
    if kind == "blind":
        return S.attack_blind()
    if kind == "reveal":
        return S.reveal_blind()
    raise HTTPException(status_code=404, detail="unknown attack")


# ---- records: more actions and proofs ------------------------------------
@app.post("/api/revoke")
def revoke(r: RevokeReq):
    return S.revoke(r.dept, r.record_id, r.reason, r.second_officer)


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
    if not 0 < old <= new <= S.log.size:
        raise ValueError("sizes out of range")
    return {"proof": S.log.consistency_proof(old, new)}


@app.post("/api/gossip")
def gossip(cp: dict):
    return S.share_checkpoint(cp)


# ---- officer keys, RTI, tenders ------------------------------------------
@app.post("/api/keys/{action}/{officer}")
def keys(action: str, officer: str):
    if action not in ("rotate", "revoke"):
        raise KeyError(action)
    return S.key_action(action, officer)


@app.get("/api/rti")
def rti():
    return S.rti.report()


@app.get("/api/rti/{app_id}/appeal.txt")
def appeal(app_id: str):
    return PlainTextResponse(S.rti.appeal_draft(app_id))


@app.post("/api/tender/{tender_id}/open")
def tender_open(tender_id: str, body: dict):
    with S.lock:
        S.tenders.open(tender_id, str(body.get("work", "Demo work")))
    S.publish()
    return S.tenders.status(tender_id)


@app.post("/api/tender/{tender_id}/close")
def tender_close(tender_id: str):
    with S.lock:
        S.tenders.close(tender_id)
    S.publish()
    return S.tenders.status(tender_id)


@app.post("/api/tender/{tender_id}/bid")
def tender_bid(tender_id: str, r: BidReq):
    """Demo shortcut: the nonce is made here. A real bidder makes the sealed hash on their own computer."""
    with S.lock:
        nonce = S.tenders.bid(tender_id, r.bidder_id, r.amount)
    S.publish()
    return {"nonce": nonce}


@app.post("/api/tender/{tender_id}/reveal")
def tender_reveal(tender_id: str, r: BidReq):
    with S.lock:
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
