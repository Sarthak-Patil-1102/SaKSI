# Demo video script (3–5 min)
Start clean: `python run_demo.py --reset`. Dashboard for steps 2 and 4–8, console for issuing, approvals and corrections.

1. **Problem (30 s)** — Pune: 38,027 "typo fix" orders; digital ≠ tamper-proof.
2. **Dashboard (30 s)** — 5 departments, the log (hashes only), 3 witnesses co-signing every 2 s.
3. **Issue and verify (50 s)** — console → Issue a 7/12 record → print it with its QR → scan the QR → compare the fields → 🟢; airplane mode → still 🟢.
4. **Insider edit (40 s)** — Attack lab: edit owner in DB → Auditor alert names the field. On the certificate, press
   "print a forged copy with this real QR" → the phone shows the real owner → "something is different" → 🔴.
5. **Deletion (20 s)** — delete an RTI reply → RECORD_DELETED. Repair both rows from the citizen's copy.
6. **Rewrite history (20 s)** — all 3 witnesses refuse to sign.
7. **Split view (20 s)** — even with 2 colluding witnesses, monitors catch it.
8. **Typo-fix swap (30 s)** — "File owner swap" → blocked by Smart Change Check, and the attempt is logged.
   In the console, fill in the deed, OTP and second officer → accepted, but flagged HIGH risk.
9. **Correction and revocation (30 s)** — console: change the area of 712-PUNE-003 → v2 → the old paper shows 🟡.
   Revoke it → 🟡 "REVOKED".
10. **Close (20 s)** — `pytest`: all tests pass; power is split; say what offline checking cannot prove.

If there is time: RTI report card, sealed bids, evidence pack, a blind attack from "Break SaKSI".
