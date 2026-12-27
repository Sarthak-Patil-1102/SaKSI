# SaKSI architecture (v0.1 — walking skeleton)

```
 Department DB (unchanged)          Witnesses (2 of 3 co-sign)
 Revenue · Education · RTI          Court · CAG · State-B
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
  (issue|correct), field_hashes{field: sha256}, prev_leaf, officer, reason, issued_ms, change_check?`
- **Leaf hash** = SHA-256(0x00 ‖ canonical(entry)) · **Node** = SHA-256(0x01 ‖ L ‖ R)
- **Checkpoint**: `origin, size, root, timestamp_ms` signed by the log; `witness_sigs{name: sig}`
- **QR bundle** (~1.3 KB): `salts, meta (entry minus field_hashes), index, proof, checkpoint`.
  The phone recomputes `field_hashes` from the printed fields — a hash in the QR is never trusted.
- **Canonical encoding**: sorted keys, no spaces, UTF-8, Unicode NFC, integers only (JCS subset).

## Proof sizes
Inclusion proof = ⌈log₂ n⌉ × 32 bytes → 544 B at 1 lakh records, 960 B at 100 crore.
