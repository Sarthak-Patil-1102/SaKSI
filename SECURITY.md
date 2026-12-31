# Security notes
**This is a hackathon prototype with synthetic data. Do not use it for real records.**

- **Crypto:** SHA-256 and Ed25519 from standard libraries (`hashlib`, `cryptography`, the browser, `@noble/ed25519` as
  a fallback). The tests compare our tree with `pymerkle` and our signatures with PyNaCl.
- **Keys:** in the demo all keys sit in `saksi-data/keys.json` (readable only by you, ignored by git). In real use each
  department, witness and officer would keep its own key in secure hardware.
- **No login:** the demo API lets anyone who can reach it change records and run attacks. It listens on this computer
  only, unless you use `--lan`.
- **Privacy:** the log holds salted field hashes, record IDs, officer names and reasons, but no citizens' names. Record
  IDs and dates are public. Deleting a record's salts makes its hashes unlinkable.
- **Legal texts:** the section 63(4) certificate and the RTI appeal are drafts for a lawyer or applicant to check.

What we catch and what we do not: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
Found a problem? Open an issue in this repository.
