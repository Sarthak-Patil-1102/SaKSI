"""Records as W3C Verifiable Credentials 2.0, signed with Ed25519 (cryptosuite eddsa-jcs-2022).

The credential goes to the citizen, never into the public log. Issuers are did:web identifiers;
did_document() is what a department would publish on its own website.
"""
from __future__ import annotations

import datetime as dt
import hashlib

from .canon import canonical
from .keys import b64, unb64, verify as ed_verify
from .registry import key_id

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
CONTEXT = ["https://www.w3.org/ns/credentials/v2", {"@vocab": "https://saksi.example/terms#"}]


def b58encode(data: bytes) -> str:
    n, out = int.from_bytes(data, "big"), ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + out


def b58decode(s: str) -> bytes:
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    return b"\0" * (len(s) - len(s.lstrip("1"))) + n.to_bytes((n.bit_length() + 7) // 8, "big")


def did(dept: str) -> str:
    return f"did:web:saksi.example:{dept.lower()}"


def did_document(dept: str, keys: dict) -> dict:
    methods = [{"id": f"{did(dept)}#{kid}", "type": "Multikey", "controller": did(dept),
                "publicKeyMultibase": "z" + b58encode(b"\xed\x01" + unb64(k["public"]))}
               for kid, k in keys.items() if k["dept"] == dept and k["revoked"] is None]
    return {"@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
            "id": did(dept), "verificationMethod": methods, "assertionMethod": [m["id"] for m in methods]}


def _hash_data(doc: dict, config: dict) -> bytes:
    return hashlib.sha256(canonical(config)).digest() + hashlib.sha256(canonical(doc)).digest()


def issue(bundle: dict, officer: str, key) -> dict:
    m = bundle["meta"]
    when = dt.datetime.fromtimestamp(m["issued_ms"] // 1000, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc = {"@context": CONTEXT, "id": f"urn:saksi:{m['dept']}:{m['record_id']}:v{m['version']}",
           "type": ["VerifiableCredential", "GovernmentRecord"], "issuer": did(m["dept"]), "validFrom": when,
           "credentialSubject": dict(bundle["printed_fields"], recordId=m["record_id"], version=m["version"]),
           "evidence": [{"type": "SaksiInclusionProof", "logIndex": bundle["index"], "proof": bundle["proof"],
                         "checkpoint": bundle["checkpoint"]}]}
    config = {"@context": CONTEXT, "type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "created": when,
              "verificationMethod": f"{did(m['dept'])}#{key_id(key.public_b64)}", "proofPurpose": "assertionMethod"}
    sig = unb64(key.sign(_hash_data(doc, config)))
    return dict(doc, proof=dict(config, proofValue="z" + b58encode(sig)))


def verify(vc: dict, keys: dict) -> bool:
    try:
        doc = {k: v for k, v in vc.items() if k != "proof"}
        config = {k: v for k, v in vc["proof"].items() if k != "proofValue"}
        issuer, kid = config["verificationMethod"].split("#")
        k = keys[kid]
        return (config["cryptosuite"] == "eddsa-jcs-2022" and issuer == doc["issuer"] == did(k["dept"])
                and k["revoked"] is None
                and ed_verify(k["public"], _hash_data(doc, config), b64(b58decode(vc["proof"]["proofValue"][1:]))))
    except (KeyError, ValueError, TypeError):
        return False
