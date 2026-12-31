"""Reference verifier (Python). The phone app (web/verify.js) does exactly the same steps.

1. Rebuild the field hashes from the PRINTED fields + salts (never trust a hash in the QR).
2. Rebuild the log entry and its leaf hash.
3. Follow the inclusion proof up to the checkpoint root.
4. Check the checkpoint: log signature + at least 2 of 3 witness signatures, using keys the
   app already trusts (never keys that come inside the QR).
5. Online only: is there a newer version? -> amber.
"""
from __future__ import annotations

import time

from . import merkle
from .canon import canonical
from .log import Checkpoint, check_checkpoint_sigs
from .records import field_hash, field_hashes
from .registry import check_entry_signatures

CACHE_DAYS = 7

OFFLINE_NOTE = ("Offline check: proves this paper matches what the log contained at the checkpoint "
                "time shown. It cannot know about corrections made after that. Go online to check "
                "for newer versions.")


def verify(printed_fields: dict, bundle: dict, trust: dict, latest_version: int | None = None) -> dict:
    try:
        fh = field_hashes(printed_fields, bundle["salts"])
    except KeyError as e:
        return {"status": "red", "reason": f"printed field {e} has no salt: paper does not match record"}
    hidden = bundle.get("hidden") or {}             # fields the holder chose not to share: only their hashes
    if set(hidden) & set(fh):
        return {"status": "red", "reason": "a field is both shown and hidden"}
    body = dict(bundle["meta"], field_hashes={**fh, **hidden})
    leaf = merkle.leaf_hash(canonical(body))
    cp = Checkpoint.from_dict(bundle["checkpoint"])
    if trust.get("origin") and cp.origin != trust["origin"]:       # a record from another state's log
        other = (trust.get("others") or {}).get(cp.origin)
        if not other:
            return {"status": "red", "reason": f"Unknown log '{cp.origin}': this app has no trusted keys for it"}
        trust = dict(other, saved_ms=trust.get("saved_ms"))
    proof = [bytes.fromhex(h) for h in bundle["proof"]]
    if not merkle.verify_inclusion(bundle["index"], cp.size, leaf, proof, bytes.fromhex(cp.root)):
        return {"status": "red", "reason": "The printed details do not match the log. "
                                           "This paper was altered or is forged."}
    ok, why = check_checkpoint_sigs(cp, trust["log"], trust["witnesses"], trust.get("quorum", 2))
    if not ok:
        return {"status": "red", "reason": f"Checkpoint not trusted: {why}"}
    if trust.get("officers") is not None:           # who signed the record, and was the key valid then?
        ok, signer = check_entry_signatures(body, bundle["index"], trust["officers"])
        if not ok:
            return {"status": "red", "reason": f"Officer signature not accepted: {signer}"}
    if bundle["index"] in (trust.get("disowned") or {}).get(body.get("dept"), []):
        return {"status": "red", "reason": "The department declared this entry forged: it was signed with a stolen key"}
    meta = bundle["meta"]
    base = {"dept": meta["dept"], "record_id": meta["record_id"], "version": meta["version"],
            "checkpoint_size": cp.size, "checkpoint_time_ms": cp.timestamp_ms, "signers": why}
    if trust.get("officers") is not None:
        base["officers"] = signer
    if hidden:
        base["hidden"] = sorted(hidden)
    if meta.get("kind") == "revoke":
        return dict(base, status="amber", reason="This record has been REVOKED. Do not accept it.")
    known = (trust.get("superseded") or {}).get(f"{meta['dept']}|{meta['record_id']}")
    if known and known["version"] > meta["version"]:            # works offline, from the saved list
        if known["revoked"]:
            return dict(base, status="amber", reason="This record was later REVOKED. Do not accept it.")
        latest_version = max(latest_version or 0, known["version"])
    if latest_version is not None and latest_version > meta["version"]:
        return dict(base, status="amber",
                    reason=f"Genuine, but a newer version (v{latest_version}) exists. Ask for the latest copy.")
    if latest_version is None and trust.get("saved_ms") and \
            time.time() * 1000 - trust["saved_ms"] > CACHE_DAYS * 86_400_000:
        return dict(base, status="amber", reason=f"Matches the log, but this phone's saved lists are more than "
                                                 f"{CACHE_DAYS} days old. Go online to check for changes.")
    note = "" if latest_version is not None else " " + OFFLINE_NOTE
    return dict(base, status="green",
                reason=f"Logged by {meta['dept']} (v{meta['version']}) and unchanged since.{note}")


def verify_receipt(r: dict, trust: dict) -> dict:
    """Check an RTI receipt: this office received exactly this question on this date."""
    e, cp = r["entry"], Checkpoint.from_dict(r["checkpoint"])
    if e.get("type") != "rti_application" or field_hash("question", r["question"], r["salt"]) != e["question_hash"]:
        return {"status": "red", "reason": "The question does not match the receipt"}
    if cp.origin != trust.get("origin") or not merkle.verify_inclusion(
            r["index"], cp.size, merkle.leaf_hash(canonical(e)), [bytes.fromhex(h) for h in r["proof"]],
            bytes.fromhex(cp.root)):
        return {"status": "red", "reason": "This receipt is not in the log"}
    ok, why = check_checkpoint_sigs(cp, trust["log"], trust["witnesses"], trust.get("quorum", 2))
    if ok:
        ok, why = check_entry_signatures(e, r["index"], trust["officers"])
    if not ok:
        return {"status": "red", "reason": why}
    return {"status": "green", "app_id": e["app_id"], "office": e["office"], "received_on": e["received_on"],
            "due_on": e["due_on"], "reason": f"{e['office']} received this application on {e['received_on']}"}
