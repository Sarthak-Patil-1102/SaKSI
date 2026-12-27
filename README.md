# SaKSI साक्षी — a tamper-evident witness for government records

**Team Aerox · INCURSION 2027 · Track 4: Glass Wall · GW-4 "Bharat Trust Log"**

India has digitised 99.8% of its land records, but **digital is not tamper-proof**: an insider with a
valid login can still edit, backdate or delete a record (Pune 2026: 38,027 Section-155 "typo fix"
orders under audit). SaKSI adds every record a department issues or changes to an **append-only Merkle
log** (the design Certificate Transparency uses for HTTPS), **co-signed by independent witnesses**, and
lets anyone verify a printed record **offline** from its QR.

## Power is split: no single party can secretly change a record
| Role | Can | Cannot |
|---|---|---|
| Department (issuer) | issue / correct records, signed | edit or delete history |
| Log operator | publish signed checkpoints | rewrite history (witnesses refuse) |
| Witnesses (Court, CAG, State-B; 2 of 3) | co-sign consistent checkpoints | create or edit records |
| Monitors (Auditor, Public) | detect rewrites, split views, DB edits, risky changes | change anything |
| Citizen / bank / court | verify paper offline | see other people's data |

## Run it
```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pytest                             # 32 tests: RFC 6962 vectors + every attack
python run_demo.py                 # dashboard http://127.0.0.1:8000 · verifier /verify.html
```

## What's in the repo
| Path | What | Owner |
|---|---|---|
| `saksi/merkle.py`, `log.py`, `keys.py`, `canon.py` | Merkle log (RFC 6962/9162), proofs, signed checkpoints, canonical encoding | Sarthak Patil |
| `saksi/records.py`, `departments.py`, `auditor.py` | Salted per-field hashing, 3 synthetic departments, DB-vs-log auditor | Piyush Pitre |
| `saksi/witness.py`, `monitor.py`, `change_check.py` | 2-of-3 witness co-signing, monitors (split view, rollback, freeze), Smart Change Check | Saloni Srivastav |
| `saksi/system.py`, `verifier.py`, `server.py`, `web/` | Wiring, reference verifier, API, dashboard, offline phone verifier, attack lab | Khadija Godme |

Docs: [Architecture](docs/ARCHITECTURE.md) · [Threat model](docs/THREAT_MODEL.md) · [Data](docs/DATA_GENERATION.md) · [Demo script](docs/DEMO_SCRIPT.md)

## What offline verification does NOT prove
It proves the paper matches what the log contained at the checkpoint shown, co-signed by 2 of 3
witnesses. It cannot know about corrections made after that checkpoint — the app says so and
checks for newer versions when online.

## Honest limits
SaKSI proves a record **has not changed since it was logged**, not that it was **true** when logged.
A false first entry still gets in, but it is public and signed by a named officer.

## Notes
- Standard crypto only: SHA-256 (`hashlib`), Ed25519 (`cryptography`; same algorithm as PyNaCl).
  No home-made cryptography. Merkle code is tested against RFC 6962 known answers.
- **All data is synthetic.** No real people, records or government systems.

MIT License · Team Aerox
