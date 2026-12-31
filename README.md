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
| Department (issuer) | issue / correct / revoke records, signed by a named officer | edit or delete history |
| Log operator | publish signed checkpoints | rewrite history (witnesses refuse) |
| Witnesses (Court, CAG, State-B; 2 of 3) | co-sign consistent checkpoints | create or edit records |
| Monitors (Auditor, Public) | detect rewrites, split views, DB edits, risky changes | change anything |
| Citizen / bank / court | verify paper offline | see other people's data |

## Run it
```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python run_demo.py                 # dashboard http://127.0.0.1:8000 · /console.html · /verify.html
```
Tests and benchmark (extra libraries are only used to cross-check our code):
```bash
pip install -r requirements-dev.txt
pytest                             # 92 tests: RFC 6962 vectors, every attack, bad input, heavy use, phone code vs Python
python scripts/benchmark.py        # 1 lakh records, attacks caught, false alarms -> docs/METRICS.md
```
`run_demo.py --reset` starts fresh, `--lan` lets a phone on the same Wi-Fi scan, `--separate-witnesses`
runs each witness as its own process. Phone setup: [docs/PHONE_SETUP.md](docs/PHONE_SETUP.md).

## What works today
| Feature | Where |
|---|---|
| Issue, correct (linked v2, v3...), revoke; five synthetic departments | `departments.py`, console |
| Edited, deleted, rolled-back or unlogged database rows are caught | `auditor.py` |
| QR with fields, salts, proof and co-signed checkpoint (about 1.4 KB at 1 lakh records) | `qr.py`, `web/qr.js` |
| Offline phone check: green, amber (newer / revoked / stale), red. English, हिन्दी, मराठी | `web/verify.html` |
| Officer signatures, second officer, key rotation and revocation | `registry.py` |
| Alerts for backdating, stolen keys, broken version chains, risky or blocked changes | `monitor.py` |
| Proof that no newer version, or no such record, exists | `record_map.py` |
| Split view caught by monitors and by phones comparing checkpoints | `monitor.py`, `web/verify.html` |
| RTI applications logged on arrival, on-time rates, overdue list, draft first appeal | `rti.py` |
| Sealed-bid tenders | `tenders.py` |
| Evidence pack with a draft BSA section 63(4) certificate | `evidence.py` |
| Village map: a plot turns red when its record is edited or deleted | console → Map |
| Time machine: who owned a plot on any date, each version checked against the log | console → Map |
| Two state logs store each other's checkpoints, so even all our witnesses together cannot rewrite history | `federation.py`, console → States |
| Bank counter: refuses land papers without a good proof, holds them if an alarm is open | `verify.html?bank` |
| RTI receipt with a QR: proof that the office received the application | `rti.py`, `web/receipt.html` |
| Fraud patterns: officers, plots and buyers linked in one picture | `patterns.py`, console → Patterns |
| Stolen key drill: list what a key signed, replace it, declare forgeries; genuine papers stay green | `registry.py`, console → Keys |
| Citizens see which official opened their record, and why | console → Records, phone |
| Share only some fields, for example a degree without the marks | certificate page |
| Results read aloud in English, Hindi or Marathi, if the phone has that voice | `web/verify.html` |
| W3C Verifiable Credentials 2.0, C2SP checkpoint text, optional public timestamp | `vc.py`, `note.py`, `anchor.py` |

Measured results: [docs/METRICS.md](docs/METRICS.md). Try to beat it: [docs/BREAK_SAKSI.md](docs/BREAK_SAKSI.md).

## What's in the repo
| Path | What | Owner |
|---|---|---|
| `saksi/merkle.py`, `log.py`, `keys.py`, `canon.py` | Merkle log (RFC 6962/9162), proofs, signed checkpoints, canonical encoding | Sarthak Patil |
| `saksi/records.py`, `departments.py`, `auditor.py` | Salted per-field hashing, 3 synthetic departments, DB-vs-log auditor | Piyush Pitre |
| `saksi/witness.py`, `monitor.py`, `change_check.py` | 2-of-3 witness co-signing, monitors (split view, rollback, freeze), Smart Change Check | Saloni Srivastav |
| `saksi/registry.py`, `record_map.py`, `tree.py`, `qr.py`, `rti.py`, `tenders.py`, `evidence.py`, `vc.py`, `note.py`, `anchor.py`, `remote_witness.py`, `federation.py`, `patterns.py`, `web/console.html`, `web/receipt.html`, `web/qr.js`, `web/i18n.js`, `web/style.css`, `web/ui.js`, `scripts/` | Officer keys, latest-version proofs, QR, RTI, tenders, evidence pack, standard formats, console, benchmark | Piyush Pitre |
| `saksi/system.py`, `verifier.py`, `server.py`, `web/` | Wiring, reference verifier, API, dashboard, offline phone verifier, attack lab | Khadija Godme |

Docs: [Architecture](docs/ARCHITECTURE.md) · [Threat model](docs/THREAT_MODEL.md) · [Data](docs/DATA_GENERATION.md) · [Demo script](docs/DEMO_SCRIPT.md) · [Security notes](SECURITY.md)

## What offline verification does NOT prove
It proves the paper matches what the log contained at the checkpoint shown, co-signed by 2 of 3
witnesses. It cannot know about corrections made after that checkpoint — the app says so and
checks for newer versions when online.

The QR carries the record's own fields, so a real QR pasted on a forged paper still scans as genuine **for the
original record**. That is why the phone shows the fields in large text and asks the person to compare them
with the paper before it gives a result.

## Honest limits
SaKSI proves a record **has not changed since it was logged**, not that it was **true** when logged.
A false first entry still gets in, but it is public and signed by a named officer.

Simulated in this demo: the owner's OTP, the SMS messages, and officer keys kept on one laptop instead of in
secure hardware. Hindi and Marathi texts still need a native reader's check.

## Notes
- Standard crypto only: SHA-256 (`hashlib`), Ed25519 (`cryptography`; same algorithm as PyNaCl).
  No home-made cryptography. Merkle code is tested against RFC 6962 known answers.
- **All data is synthetic.** No real people, records or government systems.

MIT License · Team Aerox
