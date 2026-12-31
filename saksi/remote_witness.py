"""Run a witness as its own service, on its own machine, with its own key.

  python -m saksi.remote_witness --name Court --port 9001 --log-key <log public key>

The main server then talks to it over HTTP (see run_demo.py --separate-witnesses). The witness checks the
consistency proof itself and keeps its last signed checkpoint on disk, so a restart cannot make it forget.
"""
from __future__ import annotations

import argparse
import json
import os
import urllib.request
from pathlib import Path
from types import SimpleNamespace

from pydantic import BaseModel

from .keys import KeyPair
from .log import Checkpoint
from .witness import Witness


class CosignReq(BaseModel):
    checkpoint: dict
    proof: list[str]


class RemoteWitness:
    """Client with the same interface as Witness."""

    def __init__(self, name: str, url: str) -> None:
        self.name, self.url, self.online = name, url.rstrip("/"), True
        info = self._call("/key")
        if info["name"] != name:
            raise ValueError(f"{url} is witness '{info['name']}', expected '{name}'")
        self.key = SimpleNamespace(public_b64=info["public_key"])
        self.last = Checkpoint.from_dict(info["last"]) if info["last"] else None

    def _call(self, path: str, body: dict | None = None) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.url + path, data, {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=2) as r:
            return json.load(r)

    def cosign(self, cp: Checkpoint, consistency_proof: list[str]):
        offline = {"kind": "WITNESS_OFFLINE", "witness": self.name, "detail": "not reachable"}
        if not self.online:
            return None, offline
        try:
            out = self._call("/cosign", {"checkpoint": cp.to_dict(), "proof": consistency_proof})
        except OSError:
            return None, offline
        if out["signature"]:
            self.last = cp
        return out["signature"], out["refusal"]


def make_app(name: str, log_key: str, folder: str):
    from fastapi import FastAPI

    file = Path(folder) / f"witness-{name}.json"
    saved = json.loads(file.read_text()) if file.exists() else {}
    key = KeyPair.from_private_b64(name, saved["key"]) if saved else KeyPair(name)
    w = Witness(name, log_key, key=key)
    if saved.get("last"):
        w.last = Checkpoint.from_dict(saved["last"])

    def save():
        file.parent.mkdir(parents=True, exist_ok=True)
        tmp = file.with_suffix(".tmp")
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump({"key": w.key.private_b64(), "last": w.last.to_dict() if w.last else None}, f)
        tmp.replace(file)

    save()
    app = FastAPI(title=f"SaKSI witness: {name}")

    @app.get("/key")
    def get_key():
        return {"name": name, "public_key": w.key.public_b64, "last": w.last.to_dict() if w.last else None}

    @app.post("/cosign")
    def cosign(r: CosignReq):
        sig, refusal = w.cosign(Checkpoint.from_dict(r.checkpoint), r.proof)
        if sig:
            save()                                   # saved before the signature leaves this machine
        return {"signature": sig, "refusal": refusal}
    return app


if __name__ == "__main__":
    import uvicorn
    p = argparse.ArgumentParser()
    p.add_argument("--name", required=True)
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--log-key", required=True)
    p.add_argument("--data", default="saksi-data")
    a = p.parse_args()
    uvicorn.run(make_app(a.name, a.log_key, a.data), host="127.0.0.1", port=a.port, log_level="warning")
