# Threat model
| Attack | Caught by | Status |
|---|---|---|
| Insider edits a record in the department DB | Auditor re-hashes and finds which field changed | ✅ built |
| Forged paper / edited printed text | Phone re-hashes printed fields → red | ✅ built |
| Genuine QR pasted on another document | Same → red | ✅ built |
| Log operator rewrites, deletes or reorders history | Witnesses refuse (consistency proof fails) | ✅ built |
| Split view (2 witnesses collude) | Monitors gossip checkpoints → SPLIT_VIEW | ✅ built |
| Log frozen / stops updating | Monitor freshness check → STALE_LOG | ✅ built |
| Witness offline | 2 of 3 still enough; 2 offline → no new checkpoint | ✅ built |
| Owner swap filed as a "typo fix" | Smart Change Check blocks without deed + OTP + 2nd officer; monitor alert | ✅ built |
| Bulk "typo fixes" by one officer | Monitor rule → BULK_TYPO_FIXES | ✅ built |
| Backdating | Log position + witnessed checkpoint time | ✅ by design |
| Stolen signing key | Key revocation | ⏳ planned |
| Proof that no newer version exists, offline | Sparse Merkle map | ⏳ finale |
| False first entry ("garbage in") | Not preventable: entry is public and signed by a named officer | ⚠️ limit |
| Records issued off the log | Banks/courts accept only records with a proof (policy) | ⚠️ limit |
| All 3 witnesses collude | Witnesses from different institutions + optional public anchor | ⚠️ limit |
