"""Officer keys: every record is signed by a named officer, and keys can be rotated or revoked.

- Each department has a department key. It certifies its officers' keys.
- Adding or revoking a key is itself a log entry, so nobody can quietly swap a key.
- Validity is judged by LOG POSITION: entries logged before a revocation still verify,
  entries logged after it fail. A thief cannot escape this by writing an old date.
"""
from __future__ import annotations

import hashlib
import time

from .canon import canonical
from .keys import KeyPair, unb64, verify

SIG_FIELDS = ("officer_sig", "second_sig")


def key_id(public_b64: str) -> str:
    return hashlib.sha256(unb64(public_b64)).hexdigest()[:12]


def signed_bytes(body: dict) -> bytes:
    """What officers sign: the whole log entry except the signatures themselves."""
    return canonical({k: v for k, v in body.items() if k not in SIG_FIELDS})


class KeyRegistry:
    def __init__(self, append_fn, dept_keys: dict | None = None, officers: dict | None = None) -> None:
        self.append_fn = append_fn
        self.dept_keys: dict[str, KeyPair] = dept_keys or {}
        self.officers: dict[str, dict] = officers or {}     # officer name -> {"dept", "key"}

    def add_department(self, dept: str) -> None:
        self.dept_keys.setdefault(dept, KeyPair(dept))

    def _event(self, action: str, officer: str, dept: str, public: str) -> int:
        body = {"type": "key_event", "action": action, "dept": dept, "officer": officer,
                "key_id": key_id(public), "public_key": public, "issued_ms": int(time.time() * 1000)}
        body["dept_sig"] = self.dept_keys[dept].sign(canonical(body))
        return self.append_fn(body)

    def add_officer(self, officer: str, dept: str) -> str:
        key = KeyPair(officer)
        self._event("add", officer, dept, key.public_b64)
        self.officers[officer] = {"dept": dept, "key": key}
        return key_id(key.public_b64)

    def revoke(self, officer: str) -> str:
        o = self.officers[officer]
        self._event("revoke", officer, o["dept"], o["key"].public_b64)
        return key_id(o["key"].public_b64)

    def rotate(self, officer: str) -> dict:
        """Revoke the current key and issue a new one. Older records stay valid."""
        dept = self.officers[officer]["dept"]
        return {"officer": officer, "revoked": self.revoke(officer), "added": self.add_officer(officer, dept)}

    def sign_entry(self, body: dict, officer: str, second: str | None = None) -> dict:
        """Add officer key IDs and signatures to a log entry (in place)."""
        first = self.officers[officer]
        body["officer"], body["officer_key"] = officer, key_id(first["key"].public_b64)
        if second:
            body["second_officer"] = second
            body["second_key"] = key_id(self.officers[second]["key"].public_b64)
        msg = signed_bytes(body)
        body["officer_sig"] = first["key"].sign(msg)
        if second:
            body["second_sig"] = self.officers[second]["key"].sign(msg)
        return body


def officer_keys(entries: list[dict], dept_pubs: dict) -> dict:
    """Rebuild the key list from the public log. Returns {key_id: {officer, dept, public, from, revoked}}."""
    out: dict[str, dict] = {}
    for e in entries:
        b = e["body"]
        if b.get("type") != "key_event":
            continue
        pub = dept_pubs.get(b["dept"])
        unsigned = {k: v for k, v in b.items() if k != "dept_sig"}
        if not pub or not verify(pub, canonical(unsigned), b.get("dept_sig", "")):
            continue                                        # not certified by the department: ignore
        if key_id(b["public_key"]) != b["key_id"]:
            continue
        if b["action"] == "add":
            out.setdefault(b["key_id"], {"officer": b["officer"], "dept": b["dept"], "public": b["public_key"],
                                         "from": e["index"], "revoked": None})
        elif b["action"] == "revoke" and b["key_id"] in out and out[b["key_id"]]["revoked"] is None:
            out[b["key_id"]]["revoked"] = e["index"]
    return out


def check_entry_signatures(body: dict, index: int, keys: dict) -> tuple[bool, str]:
    """Check the officer signature (and the second officer's, if any) on a logged record."""
    msg = signed_bytes(body)
    pairs = [("officer", "officer_key", "officer_sig")]
    if any(k in body for k in ("second_officer", "second_key", "second_sig")):
        pairs.append(("second_officer", "second_key", "second_sig"))
    for who, kid, sig in pairs:
        k = keys.get(body.get(kid))
        if not k or k["officer"] != body.get(who) or k["dept"] != body.get("dept"):
            return False, f"{who} key is not a registered key of {body.get('dept')}"
        if index < k["from"]:
            return False, f"{who} key was not registered yet"
        if k["revoked"] is not None and index > k["revoked"]:
            return False, f"{who} key was revoked before this record was logged"
        if not verify(k["public"], msg, body.get(sig) or ""):
            return False, f"{who} signature is invalid"
    if len(pairs) == 2 and body["second_officer"] == body["officer"]:
        return False, "the second officer must be a different person"
    return True, f"signed by {body['officer']}" + (f" and {body['second_officer']}" if len(pairs) == 2 else "")


def disowned_entries(entries: list[dict], keys: dict) -> dict:
    """{dept: [log indexes]} that a department has publicly declared forged, after a key was stolen.

    Needs two officers: otherwise a thief with one stolen key could disown genuine records.
    """
    dept_of = {e["index"]: e["body"].get("dept") for e in entries if e["body"].get("type") == "record"}
    out: dict[str, set] = {}
    for e in entries:
        b = e["body"]
        if b.get("type") == "disown" and b.get("second_officer") and check_entry_signatures(b, e["index"], keys)[0]:
            out.setdefault(b["dept"], set()).update(i for i in b["entries"] if dept_of.get(i) == b["dept"])
    return {d: sorted(x) for d, x in out.items()}
