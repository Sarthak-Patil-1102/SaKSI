"""The phone's JavaScript must agree with the Python verifier. Skipped if Node.js 20+ is not installed."""
import copy
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from saksi import merkle, qr
from saksi.system import STATE_B, SaksiSystem

ROOT = Path(__file__).resolve().parent.parent
NODE = shutil.which("node")


@pytest.mark.skipif(not NODE or int(re.match(r"v(\d+)", subprocess.run([NODE, "--version"], capture_output=True,
                    text=True).stdout).group(1)) < 20, reason="needs Node.js 20+")
def test_browser_code_agrees_with_python():
    s, b = SaksiSystem(), SaksiSystem(origin="saksi.demo/state-b", depts=STATE_B)
    s.others[b.log.origin] = b.trust()
    first = {r: qr.pack(s.bundle("REV-PUNE", r)) for r in ("712-PUNE-001", "712-PUNE-002", "712-PUNE-004")}
    before = copy.deepcopy(s.trust())
    f = s.depts["REV-PUNE"].latest("712-PUNE-001")["fields"]
    s.correct("REV-PUNE", "712-PUNE-001", dict(f, owner="New Owner"), "sale", {"deed_no": "D", "owner_otp": True,
                                                                             "second_officer": "tehsildar_02"})
    s.revoke("REV-PUNE", "712-PUNE-002", "error")
    s.key_action("revoke", "registrar_01")
    s.issue("EDU-MH", "LATE", {"student": "A"})
    t = s.trust()

    def case(code, trust=t, change=None, latest=None):
        return {"qr": code, "trust": trust, "change": change or {}, "latest": latest}
    records = {
        "ok": case(first["712-PUNE-004"], latest=1), "ok_offline": case(first["712-PUNE-004"]),
        "mismatch": case(first["712-PUNE-004"], change={"owner": "Corrupt Buyer"}),
        "newer": case(first["712-PUNE-001"]), "newer_online": case(first["712-PUNE-001"], before, latest=2),
        "two_signers": case(qr.pack(s.bundle("REV-PUNE", "712-PUNE-001"))),
        "revoked": case(first["712-PUNE-002"]), "revoked_new": case(qr.pack(s.bundle("REV-PUNE", "712-PUNE-002"))),
        "officer_revoked": case(qr.pack(s.bundle("EDU-MH", "LATE"))),
        "other_state": case(qr.pack(b.bundle("REV-STB", "712-STB-001"))),
        "unknown_log": case(qr.pack(b.bundle("REV-STB", "712-STB-001")), before | {"others": {}}),
        "stale": case(first["712-PUNE-004"], dict(t, saved_ms=1)),
        "log_sig": case(first["712-PUNE-004"], dict(t, log=b.log.key.public_b64)),
        "shared": case(qr.pack(s.share("REV-PUNE", "712-PUNE-004", ["village"]))),
        "disowned": case(first["712-PUNE-004"], dict(t, disowned={"REV-PUNE": [s.depts["REV-PUNE"].latest(
            "712-PUNE-004")["log_index"]]})),
        "quorum": case(first["712-PUNE-004"], dict(t, witnesses={})),
    }
    root = s.latest_cp.map_root
    maps = {"present": s.lookup("REV-PUNE", "712-PUNE-001")["proof"], "absent": s.lookup("REV-PUNE", "NOPE")["proof"],
            "invalid": dict(s.lookup("REV-PUNE", "712-PUNE-001")["proof"], state=None)}
    leaves = [merkle.leaf_hash(bytes([i])) for i in range(20)]
    cons = {f"c{a}_{n}": {"old": a, "new": n, "a": merkle.root(leaves[:a]).hex(), "b": merkle.root(leaves[:n]).hex(),
                          "proof": [h.hex() for h in merkle.consistency_proof(a, leaves[:n])]}
            for n in range(1, 21) for a in range(1, n + 1)}
    cons["bad"] = dict(cons["c5_9"], a="00" * 32)
    rec = s.rti.receipt("APP-002", s.latest_cp)
    receipts = {"receipt_ok": qr.pack_json("SKR1:", rec), "receipt_bad": qr.pack_json("SKR1:", dict(rec, question="?"))}
    data = {"records": records, "receipts": receipts, "maps": {k: {"proof": v, "root": root} for k, v in maps.items()}, "consistency": cons,
            "trust": t, "keysQr": qr.pack_json("SKT1:", t), "cpQr": qr.pack_json("SKC1:", s.latest_cp.to_dict())}
    # .mjs in a folder without package.json: Node 20 needs the flag to read web/*.js as modules
    run = subprocess.run([NODE, "--experimental-default-type=module", str(ROOT / "tests/browser_check.mjs")],
                         input=json.dumps(data), capture_output=True, text=True)
    if "bad option" in run.stderr:
        run = subprocess.run([NODE, str(ROOT / "tests/browser_check.mjs")], input=json.dumps(data),
                             capture_output=True, text=True)
    assert run.returncode == 0, run.stderr
    out = json.loads(run.stdout.strip().splitlines()[-1])
    want = {"newer_online": "newer", "two_signers": "ok_offline", "revoked_new": "revoked", "other_state": "ok_offline", "shared": "ok_offline"}
    for name in records:
        assert out[name] == want.get(name, name)
    for name in receipts:
        assert out[name] == name
    for name in maps:
        assert out[name] == name
    assert all(out[c] is (c != "bad") for c in cons)
    assert out["lists"] and out["keysQr"] and out["cp"]
