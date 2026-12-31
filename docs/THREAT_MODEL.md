# Threat model
| Attack | Caught by | Status |
|---|---|---|
| Insider edits a record in the department DB | Auditor re-hashes and finds which field changed | ✅ built |
| Insider deletes a record, rolls it back, edits an old version, or adds one without logging | Auditor compares both ways, all versions → RECORD_DELETED / DB_TAMPERED / NOT_IN_LOG | ✅ built |
| Tampered row "cleaned" by filing a correction on top | Corrections are refused until the row matches the log again | ✅ built |
| Edited data inside the QR, or typed fields that differ | Phone re-hashes the fields → red | ✅ built |
| Genuine QR pasted on another document | Phone shows the real fields; the **person** must see that they differ | ✅ built, needs a careful reader |
| Log operator rewrites, deletes or reorders history | Witnesses refuse (consistency proof fails) | ✅ built |
| Split view (2 witnesses collude) | Monitors gossip checkpoints → SPLIT_VIEW | ✅ built |
| Log frozen / stops updating | Monitor freshness check → STALE_LOG | ✅ built |
| Witness offline | 2 of 3 still enough; 2 offline → no new checkpoint | ✅ built |
| Owner swap filed as a "typo fix" | Smart Change Check blocks without deed + OTP + 2nd officer; monitor alert | ✅ built |
| Bulk "typo fixes" by one officer | Monitor rule → BULK_TYPO_FIXES | ✅ built |
| Backdating | Log position + witnessed checkpoint time; a claimed date over a day older → BACKDATED | ✅ built |
| Stolen signing key | Entry missing from the department's own issue list → KEY_MISUSE; then revoke the key | ✅ built |
| Record signed with a revoked or unknown key | Phone → red; monitor → BAD_OFFICER_SIGNATURE | ✅ built |
| Thief's forged papers still scan green after the theft | Two officers declare those entries forged → phone red once it updates its lists; genuine papers stay green | ✅ built |
| Thief uses one stolen key to disown genuine records | Disowning needs two officers; otherwise ignored, with an alarm | ✅ built |
| "Old record" label used to backdate a new one | Each department closes its import once, in the log → BACKDATED | ✅ built |
| Office denies it received an RTI application | Citizen's receipt QR proves it | ✅ built |
| Many small approved changes that favour one buyer | FRAUD_PATTERN at 3 or more records | ✅ built, simple rule |
| Second "version 1", or a gap in versions | Monitor → BROKEN_VERSION_CHAIN | ✅ built |
| Tender bid changed or added after closing | Sealed hash does not match, or it comes after the close entry | ✅ built |
| Missing RTI reply | Application is logged on arrival → overdue in the public report | ✅ built |
| Server hides a newer version | Latest-version proof, checked on the phone (needs one online look-up) | ✅ built |
| False first entry ("garbage in") | Not preventable: entry is public and signed by a named officer | ⚠️ limit |
| Records issued off the log | Banks/courts accept only records with a proof (policy) | ⚠️ limit |
| All 3 witnesses and the log operator collude | The other state's log holds our older checkpoint → PEER_REWRITTEN | ✅ built; a fork made after the last stored checkpoint is seen only when the next one is compared |
| Everyone in both states colludes | Optional public anchor | ⚠️ limit |
| Two people with similar names not in our name list | Spelling check may call it a typo; owner still gets a message | ⚠️ limit |
| Insider controls both the database and the department's issue list | Can make a stolen-key entry look normal; the entry is still public | ⚠️ limit |
| Fake server on a phone's very first visit | Keys are trusted on first use: scan the key QR from a source you trust | ⚠️ limit |
| Official reads the database directly, not through SaKSI | The access log shows only views made through SaKSI | ⚠️ limit |
| Imported old dates and owners | Proven unchanged since import, not proven true | ⚠️ limit |
| Someone puts a name in the free-text reason | Reasons are public: officers must not write personal data there | ⚠️ limit |
