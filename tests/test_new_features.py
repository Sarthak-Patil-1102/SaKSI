"""Tests for the second round of features, and attempts to break them."""
import json
import re

import pytest

from saksi import qr, verifier
from saksi.federation import Federation
from saksi.record_map import verify_map_proof
from saksi.records import field_hashes, new_salts
from saksi.system import STATE_B, SaksiSystem

REV, R1, R2 = "REV-PUNE", "712-PUNE-001", "712-PUNE-002"
FULL = {"deed_no": "D", "owner_otp": True, "second_officer": "tehsildar_02"}


@pytest.fixture
def s():
    return SaksiSystem(plots=16)


def kinds(s):
    return {a["kind"] for a in s.alerts()}


def pair():
    a, b = SaksiSystem(), SaksiSystem(origin="saksi.demo/state-b", depts=STATE_B, seed=11)
    f = Federation(a, b)
    f.tick()
    return a, b, f


# ---- states
def test_states_store_each_other_and_then_go_quiet():
    a, b, f = pair()
    sizes = None
    for _ in range(5):
        f.tick()
        sizes, before = (a.log.size, b.log.size), sizes
    assert sizes == before and a.alerts() == b.alerts() == []
    a.issue(REV, "NEW", {"owner": "X"})
    f.tick()
    assert f.status()[0]["size"] >= a.log.size - 1


def test_all_witnesses_colluding_is_caught_by_the_other_state():
    a, b, f = pair()
    assert f.attack_everyone_colludes()[0]["kind"] == "PEER_REWRITTEN"
    assert "PEER_REWRITTEN" in kinds(a) and "PEER_REWRITTEN" in kinds(b)
    n = b.log.size
    f.tick()
    assert b.log.size == n                               # the forgery itself was never stored


# ---- RTI receipts
def test_receipt_cannot_be_changed(s):
    r = s.rti.receipt("APP-002", s.latest_cp)
    assert verifier.verify_receipt(r, s.trust())["status"] == "green"
    for change in ({"question": "Other"}, {"index": r["index"] + 1}, {"proof": r["proof"][1:]},
                   {"entry": dict(r["entry"], received_on="2020-01-01")},
                   {"checkpoint": dict(r["checkpoint"], witness_sigs={})}):
        assert verifier.verify_receipt(dict(r, **change), s.trust())["status"] == "red"


# ---- sharing only some fields
def test_shared_copy_hides_values_but_cannot_lie(s):
    full = s.bundle("EDU-MH", "DEG-MH-001")
    b = qr.unpack(qr.pack(s.share("EDU-MH", "DEG-MH-001", ["degree"])))
    out = s.verify(b["printed_fields"], b)
    assert out["status"] == "green" and out["hidden"] == ["cgpa_x100", "student", "university", "year"]
    assert full["printed_fields"]["student"] not in json.dumps(b, ensure_ascii=False)
    assert full["salts"]["student"] not in json.dumps(b)
    assert s.verify(dict(b["printed_fields"], degree="PhD"), b)["status"] == "red"
    assert s.verify(b["printed_fields"], dict(b, hidden=dict(b["hidden"], degree="00" * 32)))["status"] == "red"
    assert s.verify(b["printed_fields"], dict(b, hidden={}))["status"] == "red"
    with pytest.raises(ValueError):
        s.share("EDU-MH", "DEG-MH-001", ["nope"])


# ---- stolen key drill
def forge(s, rid, version=1, prev=None):
    """A thief's record, complete with a paper copy that passes every signature check."""
    f = {"owner": "Thief", "synthetic": True}
    salts = new_salts(f)
    body = {"type": "record", "dept": REV, "record_type": "7/12", "record_id": rid, "version": version,
            "kind": "issue" if version == 1 else "correct", "field_hashes": field_hashes(f, salts), "prev_leaf": prev,
            "reason": "new record", "issued_ms": 1}
    idx = s.log.append(s.registry.sign_entry(body, "talathi_01"))
    s.publish()
    meta = {k: v for k, v in s.log.entry(idx).items() if k != "field_hashes"}
    return {"printed_fields": f, "salts": salts, "meta": meta, "index": idx,
            "proof": s.log.inclusion_proof(idx, s.latest_cp.size), "checkpoint": s.latest_cp.to_dict()}


def test_forgery_fails_after_containment_and_old_papers_stay_green(s):
    real, fake = s.bundle(REV, R1), forge(s, "FAKE-1")
    assert s.verify(fake["printed_fields"], fake)["status"] == "green"     # why containment is needed
    assert "KEY_MISUSE" in kinds(s) and [x["record_id"] for x in s.key_report("talathi_01")["forged"]] == ["FAKE-1"]
    s.contain("talathi_01")
    assert s.verify(fake["printed_fields"], fake)["status"] == "red"
    assert s.verify(real["printed_fields"], real)["status"] == "green"
    assert kinds(s) == {"ENTRIES_DISOWNED"}
    r = s.lookup(REV, "FAKE-1")
    assert verify_map_proof(r["proof"], r["checkpoint"]["map_root"]) == "absent"


def test_forged_new_version_is_rolled_back_and_real_changes_continue(s):
    old = s.bundle(REV, R1)
    forge(s, R1, 2, s.log.map.state[(REV, R1)]["leaf"])
    assert s.verify(old["printed_fields"], old)["status"] == "amber"
    s.contain("talathi_01")
    assert s.verify(old["printed_fields"], old)["status"] == "green"
    f = s.depts[REV].latest(R1)["fields"]
    assert s.correct(REV, R1, dict(f, area_are=f["area_are"] + 1), "re-measured")["version"] == 2
    assert kinds(s) == {"ENTRIES_DISOWNED"}


def test_disown_from_another_department_is_ignored(s):
    target = s.depts[REV].latest(R1)["log_index"]
    s.log.append(s.registry.sign_entry({"type": "disown", "dept": "EDU-MH", "entries": [target], "reason": "x",
                                        "issued_ms": 1}, "registrar_01", "controller_02"))
    s.publish()
    b = s.bundle(REV, R1)
    assert s.verify(b["printed_fields"], b)["status"] == "green"


def test_one_stolen_key_cannot_disown_genuine_records(s):
    target = s.depts[REV].latest(R1)["log_index"]
    s.log.append(s.registry.sign_entry({"type": "disown", "dept": REV, "entries": [target], "reason": "x",
                                        "issued_ms": 1}, "talathi_01"))
    s.publish()
    b = s.bundle(REV, R1)
    assert s.verify(b["printed_fields"], b)["status"] == "green" and kinds(s) == {"BAD_OFFICER_SIGNATURE"}
    assert s.log.map.state[(REV, R1)]["latest"] == 1


def test_unsigned_disown_raises_an_alarm_and_is_not_trusted(s):
    s.log.append({"type": "disown", "dept": REV, "entries": [s.depts[REV].latest(R1)["log_index"]], "reason": "x"})
    s.publish()
    assert "BAD_OFFICER_SIGNATURE" in kinds(s) and s.trust()["disowned"] == {}


# ---- time machine and imports
def test_timeline_shows_owners_over_time_and_flags_tampering(s):
    t = s.timeline(REV, "712-PUNE-009")
    assert [x["version"] for x in t] == [1, 2, 3, 4] and all(x["matches_log"] and x["imported"] for x in t)
    assert [x["from_ms"] for x in t] == sorted(x["from_ms"] for x in t)
    s.attack_insider_edit(REV, "712-PUNE-009")
    assert [x["matches_log"] for x in s.timeline(REV, "712-PUNE-009")] == [True, True, True, False]


def test_import_label_cannot_be_used_to_backdate_later(s):
    assert s.alerts() == []
    s.depts[REV].issue("SNEAKY", {"owner": "X"}, {"legacy_import": True, "claimed_ms": 0})
    s.publish()
    assert kinds(s) == {"BACKDATED"}


# ---- map, bank flags, patterns, who looked
def test_map_shows_edits_and_deletions(s):
    assert {p["status"] for p in s.plots()} == {"green"} and len(s.plots()) == 16
    s.attack_insider_edit(REV, R1)
    s.attack_delete(REV, R2)
    red = {p["record_id"]: p for p in s.plots() if p["status"] == "red"}
    assert set(red) == {R1, R2} and red[R1]["changed"] == ["owner"] and red[R2]["fields"] is None
    s.undo_attacks()
    assert {p["status"] for p in s.plots()} == {"green"}


def test_blocked_attempt_does_not_punish_the_owner(s):
    f = s.depts[REV].latest(R1)["fields"]
    with pytest.raises(PermissionError):
        s.correct(REV, R1, dict(f, owner="Corrupt Buyer"), "typo")
    assert s.flags(REV, R1) == []


def test_scam_is_shown_as_one_pattern(s):
    alerts = s.attack_scam()
    assert {a["rule"] for a in alerts} == {"same_buyer", "same_officer", "same_pair"}
    assert "FRAUD_PATTERN" in s.flags(REV, "712-PUNE-016")
    assert "Corrupt Buyer" not in json.dumps(s.log.entries())


def test_two_honest_sales_are_not_a_pattern(s):
    for rid in (R1, "712-PUNE-003"):
        s.correct(REV, rid, dict(s.depts[REV].latest(rid)["fields"], owner="Honest Farmer"), "sale", FULL)
    assert s.patterns()["findings"] == [] and s.alerts() == []


def test_every_look_is_logged_once_and_only_by_real_officers(s):
    for _ in range(3):
        s.open_record(REV, R1, "talathi_01", "counter service")
    assert len(s.accesses(REV, R1)) == 1 and s.alerts() == []
    for who in ("nobody", "registrar_01"):
        with pytest.raises(PermissionError):
            s.open_record(REV, R1, who, "x")


def test_restart_keeps_every_feature(tmp_path):
    a = SaksiSystem(data_dir=str(tmp_path), plots=16)
    forge(a, "FAKE-1")
    a.contain("talathi_01")
    a.open_record(REV, R1, "talathi_01", "x")
    b = SaksiSystem(data_dir=str(tmp_path), plots=16)
    assert kinds(b) == {"ENTRIES_DISOWNED"} and len(b.accesses(REV, R1)) == 1
    assert b.rti.receipt("APP-001", b.latest_cp) and len(b.timeline(REV, "712-PUNE-009")) == 4


# ---- the whole API: normal use works, and bad input never crashes it
@pytest.fixture(scope="module")
def api():
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient
    import server
    return TestClient(server.app, raise_server_exceptions=False)


def test_api_rejects_bad_records(api):
    good = {"owner": "Test", "village": "Demo", "survey_no": "1", "area_are": 5}
    send = lambda rid="OK-1", **f: api.post("/api/issue", json={"dept": REV, "record_id": rid,
                                                               "fields": {**good, **f}}).status_code
    assert send("a b") == send("a/b") == send("a|b") == send("") == send("x" * 41) == 409
    assert send(owner="") == send(owner=5) == send(area_are="5") == send(area_are=-1) == send(area_are=1.5) == 409
    assert send(extra="x") == send(owner="a\nb") == send(owner="x" * 81) == 409
    assert send(owner="<script>alert(1)</script>") == 200 and send() == 409
    assert api.post("/api/issue", json={"dept": REV, "record_id": "Z", "fields": {}}).status_code == 409


def test_api_never_crashes(api):
    """Calls every route with odd values. Any 4xx is fine, a 500 is not."""
    odd = ["712-PUNE-001", "nope", "%00", "..", "अ", "x" * 300, "-1"]
    bodies = [None, {}, [], {"dept": REV}, {"dept": 5, "record_id": [], "fields": 1}, {"on": "x"}, {"dept": {}},
              {"name": None}, {"amount": -1, "bidder_id": "x"}, {"amount": 10 ** 30, "bidder_id": "a", "nonce": "z"},
              {"dept": REV, "record_id": R1, "fields": {"owner": None}, "reason": "", "approvals": {"second_officer": []}},
              {"dept": REV, "record_id": R1, "reason": "x", "second_officer": "nobody"},
              {"printed_fields": {}, "bundle": {}}, {"printed_fields": {"a": 1}, "bundle": {"salts": [], "meta": 1}},
              {"origin": 1, "size": "x", "root": "zz", "timestamp_ms": 1}, {"text": "\ud800"[:0]},
              {"dept": REV, "record_id": R1, "officer": "x", "purpose": "y" * 999}, {"office": "", "question": ""}]
    bad, seen = [], 0
    for path, ops in api.get("/openapi.json").json()["paths"].items():
        for method in ops:
            if method == "get":
                calls = [(v, q) for v in odd for q in ("", "?show=owner,zz", "?old=0&new=9", "?old=-5&new=x")]
            else:
                calls = [(v, b) for v in odd[:5] for b in bodies]
            for v, x in calls:
                url = re.sub(r"\{dept\}", REV if v != "nope" else "nope", path)
                url = re.sub(r"\{[a-z_]+\}", v, url)
                r = api.get(url + x) if method == "get" else api.post(url, json=x)
                seen += 1
                if r.status_code >= 500:
                    bad.append((method, url[:60], x, r.status_code))
    assert seen > 1000 and bad == []
    assert api.get("/api/state").status_code == 200


def test_many_people_at_once(api):
    from concurrent.futures import ThreadPoolExecutor
    good = {"owner": "Test", "village": "Demo", "survey_no": "1", "area_are": 5}

    def work(i):
        a = api.post("/api/issue", json={"dept": REV, "record_id": f"BUSY-{i}", "fields": good}).status_code
        return [a] + [api.get(p).status_code for p in ("/api/state", "/api/plots", "/api/trust", "/api/patterns",
                                                       f"/api/qr/record/{REV}/BUSY-{i}.svg", "/api/rti",
                                                       f"/api/lookup/{REV}/BUSY-{i}", "/api/rti/APP-002/appeal.txt",
                                                       f"/api/evidence/{REV}/BUSY-{i}.zip")]
    with ThreadPoolExecutor(12) as pool:
        codes = [c for r in pool.map(work, range(24)) for c in r]
    assert set(codes) == {200}
