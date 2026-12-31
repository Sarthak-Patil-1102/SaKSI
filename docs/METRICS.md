# Measured results

Made by `python scripts/benchmark.py`. Synthetic data, fixed seed. Python 3.14.10 on Darwin arm64, one process.

| What | Result | Target |
|---|---|---|
| Hash and log 100,000 records | 4.5 s |  |
| Make 100,000 inclusion proofs | 0.98 s |  |
| Verify 100,000 different inclusion proofs | 0.90 s | under 2 s |
| Largest inclusion proof | 544 bytes | 544 bytes at 1 lakh |
| Same, also re-hashing all 100,000 entries | 1.93 s |  |
| Checkpoint after a change, at 100,000 records | 0.28 s |  |
| Scripted attacks caught | 8 of 8 | all |
| Slowest detection, once a check runs | 8 ms | checks run every 2 s |
| Random blind attacks caught | 50 of 50 | all |
| False alarms in 100 honest corrections | 0 | 0 |
| QR content with a 1-lakh-size proof | 1387 bytes | 1-1.5 KB |

The attack counts cover the attacks listed in this script, not every possible attack. What we do not catch is in [THREAT_MODEL.md](THREAT_MODEL.md).
