"""One command for every number we quote. Run:  python scripts/benchmark.py [records]

Needs requirements-dev.txt (Faker). Writes docs/METRICS.md. All data is synthetic, with a fixed seed.
"""
from __future__ import annotations

import platform
import random
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from faker import Faker

from saksi import merkle, qr
from saksi.canon import canonical
from saksi.log import TransparencyLog
from saksi.records import field_hashes
from saksi.system import SaksiSystem

N = int(sys.argv[1]) if len(sys.argv) > 1 else 100_000
rows: list[tuple[str, str, str]] = []


def timed(fn):
    t = time.perf_counter()
    out = fn()
    return out, time.perf_counter() - t


def scale() -> None:
    fake, rng = Faker("en_IN"), random.Random(7)
    Faker.seed(7)
    names = [fake.name() for _ in range(2000)]
    log = TransparencyLog()

    def fill():
        for i in range(N):
            f = {"owner": rng.choice(names), "village": "Demo Gaon", "survey_no": str(i),
                 "area_are": rng.randint(20, 400), "synthetic": True}
            salts = {k: f"{rng.getrandbits(128):032x}" for k in f}
            log.append({"type": "record", "dept": "BENCH", "record_type": "7/12", "record_id": f"R{i}", "version": 1,
                        "kind": "issue", "field_hashes": field_hashes(f, salts), "prev_leaf": None,
                        "officer": "bench", "reason": "new record", "issued_ms": 1})
    _, t = timed(fill)
    rows.append((f"Hash and log {N:,} records", f"{t:.1f} s", ""))
    root, t = timed(log.root)
    proofs, t = timed(lambda: [log.inclusion_proof(i) for i in range(N)])
    rows.append((f"Make {N:,} inclusion proofs", f"{t:.2f} s", ""))
    raw = [[bytes.fromhex(h) for h in p] for p in proofs]
    leaves = log._leaves
    ok, t = timed(lambda: all(merkle.verify_inclusion(i, N, leaves[i], raw[i], root) for i in range(N)))
    assert ok
    rows.append((f"Verify {N:,} different inclusion proofs", f"{t:.2f} s", "under 2 s"))
    rows.append(("Largest inclusion proof", f"{max(map(len, raw)) * 32} bytes", "544 bytes at 1 lakh"))
    entries = log.entries()

    def full():
        return all(merkle.verify_inclusion(e["index"], N, merkle.leaf_hash(canonical(e["body"])), raw[e["index"]], root)
                   for e in entries)
    ok, t = timed(full)
    assert ok
    rows.append((f"Same, also re-hashing all {N:,} entries", f"{t:.2f} s", ""))
    log.map.root_hex()
    log.append(dict(entries[0]["body"], record_id="EXTRA"))
    _, t = timed(log.checkpoint)
    rows.append((f"Checkpoint after a change, at {N:,} records", f"{t:.2f} s", ""))


ATTACKS = {
    "Database edit": lambda s: s.attack_insider_edit(),
    "Database deletion": lambda s: s.attack_delete(),
    "Rollback to an older version": lambda s: (s.correct("REV-PUNE", "712-PUNE-002", dict(
        s.depts["REV-PUNE"].latest("712-PUNE-002")["fields"], village="Test Nagar 2"), "address fix"),
        s.depts["REV-PUNE"].insider_delete("712-PUNE-002", 2), s.publish()),
    "Backdated record": lambda s: s.attack_backdate(),
    "Stolen officer key": lambda s: s.attack_stolen_key(),
    "Rewritten history": lambda s: s.attack_rewrite_history(),
    "Split view, two witnesses colluding": lambda s: s.attack_split_view(),
    "Owner swap filed as a typo": lambda s: swap(s),
}


def swap(s):
    f = s.depts["REV-PUNE"].latest("712-PUNE-002")["fields"]
    try:
        s.correct("REV-PUNE", "712-PUNE-002", dict(f, owner="Corrupt Buyer"), "typo fix")
    except PermissionError:
        pass


def attacks() -> None:
    caught, slowest = 0, 0.0
    for name, run in ATTACKS.items():
        s = SaksiSystem()
        assert not s.alerts()
        _, t = timed(lambda: run(s))
        caught += bool(s.alerts())
        slowest = max(slowest, t)
        if not s.alerts():
            print("MISSED:", name)
    rows.append(("Scripted attacks caught", f"{caught} of {len(ATTACKS)}", "all"))
    rows.append(("Slowest detection, once a check runs", f"{slowest * 1000:.0f} ms", "checks run every 2 s"))
    blind = 0
    for i in range(50):
        s = SaksiSystem(seed=i)
        s.attack_blind()
        blind += bool(s.alerts())
    rows.append(("Random blind attacks caught", f"{blind} of 50", "all"))
    s, ops = SaksiSystem(records_per_dept=10), 0
    for i in range(100):
        rid = f"712-PUNE-{i % 10 + 1:03d}"
        f = s.depts["REV-PUNE"].latest(rid)["fields"]
        s.correct("REV-PUNE", rid, dict(f, village=f"Demo Gaon {i}"), "address updated")
        ops += 1
    rows.append((f"False alarms in {ops} honest corrections", str(len(s.alerts())), "0"))
    b = s.bundle("REV-PUNE", "712-PUNE-001")
    b = dict(b, proof=(b["proof"] + ["ab" * 32] * 17)[:17])
    rows.append(("QR content with a 1-lakh-size proof", f"{len(qr.b45decode(qr.pack(b)[4:]))} bytes", "1-1.5 KB"))


if __name__ == "__main__":
    scale()
    attacks()
    text = ("# Measured results\n\nMade by `python scripts/benchmark.py`. Synthetic data, fixed seed. "
            f"Python {platform.python_version()} on {platform.system()} {platform.machine()}, one process.\n\n"
            "| What | Result | Target |\n|---|---|---|\n" + "".join(f"| {a} | {b} | {c} |\n" for a, b, c in rows)
            + "\nThe attack counts cover the attacks listed in this script, not every possible attack. "
              "What we do not catch is in [THREAT_MODEL.md](THREAT_MODEL.md).\n")
    (Path(__file__).resolve().parent.parent / "docs" / "METRICS.md").write_text(text, encoding="utf-8")
    print(text)
