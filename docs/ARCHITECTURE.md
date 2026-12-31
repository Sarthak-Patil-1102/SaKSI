# SaKSI architecture (v0.2)

```
 Department DB (unchanged)          Witnesses (2 of 3 co-sign)
 Revenue · Education · RTI · Health · Procurement   Court · CAG · State-B
        │ issue / correct                ▲ consistency proof
        ▼                                │
   Adapter ──► Transparency log ──► signed checkpoint (size, root, time)
   (salted       append-only SQLite        │
   field         + RFC 6962 Merkle tree    ├──► Monitors: Auditor + Public
   hashes)                                 │      rewrite · rollback · freeze · split view · rules
        │                                  │
        ▼                                  ▼
   Paper record + QR ──scan──► Phone verifier (offline): re-hash printed fields → inclusion proof
                                → log sig + 2/3 witness sigs → 🟢 / 🟡 / 🔴
```

## Data formats
- **Log entry** (public, no personal data): `type, dept, record_type, record_id, version, kind
  (issue|correct|revoke), field_hashes{field: sha256}, prev_leaf, officer, officer_key, officer_sig, reason,
  issued_ms, change_check?, approvals?, second_officer?, second_key?, second_sig?, claimed_ms?`
- **Other entry types**: `key_event`, `blocked_change`, `rti_application`, `rti_answer`, `tender_open`,
  `bid_commit`, `tender_close`, `bid_reveal`, `access` (who opened a record), `import_closed`, `disown` (needs two
  officers). All are signed by an officer (key events by the department key). `peer_checkpoint` holds another
  state's checkpoint, which carries that state's own signatures.
- **Leaf hash** = SHA-256(0x00 ‖ canonical(entry)) · **Node** = SHA-256(0x01 ‖ L ‖ R)
- **Checkpoint**: `origin, size, root, timestamp_ms, map_root` signed by the log; `witness_sigs{name: sig}`
- **QR** (~1.1 KB in the demo, ~1.4 KB at 1 lakh records): `fields, salts, meta (entry minus field_hashes), index,
  proof, checkpoint` with 2 witness signatures. `"SK1:" + base45(length | zlib(JSON) | raw hashes and signatures)`.
  The phone recomputes `field_hashes` from the fields (a hash in the QR is never trusted), then the person
  compares the fields on screen with the paper.
- **Shared copy**: `hidden{field: hash}` replaces the fields the holder leaves out. Their salts are left out too, so
  the values cannot be guessed. The phone names what is hidden.
- **RTI receipt QR** (`SKR1:`): the application entry, question, salt, inclusion proof and checkpoint.
- **Latest-version map** (`record_map.py`): sparse Merkle tree, record ID -> latest version. Its root is in the
  checkpoint. Witnesses sign that root; monitors rebuild the map from the log and check it is right.
- **Phone lists**: officer keys and newer versions, signed by the log and saved for offline use. The log and
  witness keys are pinned on first use, and a later change shows a warning.
- **Canonical encoding**: sorted keys, no spaces, UTF-8, Unicode NFC, integers only (JCS subset).

## Proof sizes
Inclusion proof = ⌈log₂ n⌉ × 32 bytes → 544 B at 1 lakh records, 960 B at 100 crore.

## Scaling
`tree.py` keeps finished subtrees, so roots and proofs need about log2(n) hashes. Known limits of this prototype:
the auditor re-reads the whole log on every tick, and the latest-version map is rebuilt after each change (see
METRICS.md). For crores of records, use change-data capture for the auditor and serve the log as static tiles.
