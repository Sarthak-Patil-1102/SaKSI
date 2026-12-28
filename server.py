"""SaKSI demo API (FastAPI). Run with:  python run_demo.py   then open http://127.0.0.1:8000"""
from __future__ import annotations

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from saksi.system import SaksiSystem

app = FastAPI(title="SaKSI", description="Tamper-evident transparency log for government records")
S = SaksiSystem()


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
    try:
        return S.bundle(dept, record_id)
    except (KeyError, TypeError):
        raise HTTPException(status_code=404, detail="record not found")


@app.get("/api/latest/{dept}/{record_id}")
def latest(dept: str, record_id: str):
    return {"version": S.latest_version(dept, record_id)}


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
    raise HTTPException(status_code=404, detail="unknown attack")


@app.get("/")
def home():
    return FileResponse("web/index.html")


app.mount("/", StaticFiles(directory="web"), name="web")
S.start_ticker(2.0)
