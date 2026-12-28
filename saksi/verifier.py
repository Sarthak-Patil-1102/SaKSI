"""Reference verifier (Python). The phone app (web/verify.js) does exactly the same steps.

1. Rebuild the field hashes from the PRINTED fields + salts (never trust a hash in the QR).
2. Rebuild the log entry and its leaf hash.
3. Follow the inclusion proof up to the checkpoint root.
4. Check the checkpoint: log signature + at least 2 of 3 witness signatures, using keys the
   app already trusts (never keys that come inside the QR).
5. Online only: is there a newer version? -> amber.
"""
from __future__ import annotations

from . import merkle
from .canon import canonical
from .log import Checkpoint, check_checkpoint_sigs
from .records import field_hashes

OFFLINE_NOTE = ("Offline check: proves this paper matches what the log contained at the checkpoint "
                "time shown. It cannot know about corrections made after that. Go online to check "
                "for newer versions.")


def verify(printed_fields: dict, bundle: dict, trust: dict, latest_version: int | None = None) -> dict:
    try:
        fh = field_hashes(printed_fields, bundle["salts"])
    except KeyError as e:
        return {"status": "red", "reason": f"printed field {e} has no salt: paper does not match record"}
    body = dict(bundle["meta"], field_hashes=fh)
    leaf = merkle.leaf_hash(canonical(body))
    cp = Checkpoint.from_dict(bundle["checkpoint"])
    proof = [bytes.fromhex(h) for h in bundle["proof"]]
    if not merkle.verify_inclusion(bundle["index"], cp.size, leaf, proof, bytes.fromhex(cp.root)):
        return {"status": "red", "reason": "The printed details do not match the log. "
                                           "This paper was altered or is forged."}
    ok, why = check_checkpoint_sigs(cp, trust["log"], trust["witnesses"], trust.get("quorum", 2))
    if not ok:
        return {"status": "red", "reason": f"Checkpoint not trusted: {why}"}
    meta = bundle["meta"]
    base = {"dept": meta["dept"], "record_id": meta["record_id"], "version": meta["version"],
            "checkpoint_size": cp.size, "checkpoint_time_ms": cp.timestamp_ms, "signers": why}
    if latest_version is not None and latest_version > meta["version"]:
        return dict(base, status="amber",
                    reason=f"Genuine, but a newer version (v{latest_version}) exists. Ask for the latest copy.")
    note = "" if latest_version is not None else " " + OFFLINE_NOTE
    return dict(base, status="green",
                reason=f"Logged by {meta['dept']} (v{meta['version']}) and unchanged since.{note}")
