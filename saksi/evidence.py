"""Evidence pack: one ZIP with the record, proofs, signed checkpoints, alerts, file hashes and a DRAFT
certificate in the shape of section 63(4), Bharatiya Sakshya Adhiniyam 2023.

It is a starting point for a lawyer, not legal advice. A court decides what is admissible.
"""
from __future__ import annotations

import hashlib
import io
import json
import zipfile

CERT = """DRAFT CERTIFICATE - section 63(4), Bharatiya Sakshya Adhiniyam 2023
SYNTHETIC DEMO DATA. Not legal advice. Have a lawyer check it against the form in the Act's Schedule.

PART A (to be filled by the party producing the record)
I, [name], [designation / address], state that the electronic record listed below was produced from
[device or system, make, model, serial number], which was under my lawful control and working properly.
Record: {name}
Log entry: #{index}    Checkpoint size: {size}

PART B (to be filled by an expert)
I, [name and qualification], have examined the files listed below.
Hash algorithm used: SHA-256

{hashes}

Date: [date]    Place: [place]    Signature: [signature]
"""

README = """HOW TO CHECK THIS PACK
1. Recompute the SHA-256 of each file and compare it with manifest.json.
2. verification.json shows whether the record matches the log and who signed it.
3. bundle.json holds the inclusion proof and the co-signed checkpoint. Check it with saksi/verifier.py
   using keys you got from a source you trust, NOT only the copy in trusted_keys.json.
4. alerts.json lists the alarms for this record. HISTORY_REWRITTEN and SPLIT_VIEW alarms include both
   signed checkpoints.
"""


def build(name: str, bundle: dict, log_entry: dict, verification: dict, trust: dict, alerts: list[dict]) -> bytes:
    def j(x):
        return json.dumps(x, ensure_ascii=False, indent=2, sort_keys=True).encode()
    files = {"bundle.json": j(bundle), "log_entry.json": j(log_entry), "verification.json": j(verification),
             "trusted_keys.json": j(trust), "alerts.json": j(alerts), "README.txt": README.encode()}
    hashes = {n: hashlib.sha256(d).hexdigest() for n, d in files.items()}
    files["section_63_certificate_DRAFT.txt"] = CERT.format(
        name=name, index=bundle["index"], size=bundle["checkpoint"]["size"],
        hashes="\n".join(f"{h}  {n}" for n, h in hashes.items())).encode()
    files["manifest.json"] = j({"algorithm": "SHA-256", "files": {
        n: hashlib.sha256(d).hexdigest() for n, d in files.items()}})
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for n, d in files.items():
            z.writestr(n, d)
    return buf.getvalue()
