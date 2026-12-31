"""One test for each thing the pitch promises beyond the basic log."""
import datetime as dt
import io
import json
import time
import zipfile

import pytest

from saksi import note, qr, vc
from saksi.change_check import check
from saksi.record_map import verify_map_proof
from saksi.system import STATE_B, SaksiSystem

REV, R1, R2 = "REV-PUNE", "712-PUNE-001", "712-PUNE-002"


@pytest.fixture
def s():
    return SaksiSystem()


def kinds(s):
    return {a["kind"] for a in s.alerts()}


def fields(s, rid=R1, dept=REV):
    return s.depts[dept].latest(rid)["fields"]


# ---- database attacks
def test_deleted_record_is_caught_then_repaired_from_citizen_copy(s):
    s.attack_delete()
    assert kinds(s) == {"RECORD_DELETED"}
    s.undo_attacks()
    assert s.alerts() == []


def test_rollback_to_old_version_is_caught(s):
    s.correct(REV, R1, dict(fields(s), area_are=fields(s)["area_are"] + 1), "re-measured")
    s.depts[REV].insider_delete(R1, 2)
    s.publish()
    assert kinds(s) == {"RECORD_DELETED"} and s.latest_version(REV, R1) == 2


def test_edit_of_an_old_version_is_caught(s):
    s.correct(REV, R1, dict(fields(s), area_are=fields(s)["area_are"] + 1), "re-measured")
    db = s.depts[REV].db
    db.execute("UPDATE records SET fields=? WHERE record_id=? AND version=1", (json.dumps({"owner": "X"}), R1))
    s.publish()
    assert kinds(s) == {"DB_TAMPERED"}


def test_row_added_without_logging_is_caught(s):
    s.depts[REV].db.execute("INSERT INTO records VALUES ('GHOST',1,'issue','{}','{}',3)")
    s.publish()
    assert kinds(s) == {"NOT_IN_LOG"}


def test_correction_cannot_launder_a_tampered_row(s):
    s.attack_insider_edit()
    with pytest.raises(PermissionError):
        s.correct(REV, R1, dict(fields(s), area_are=99), "re-measured")
    assert "DB_TAMPERED" in kinds(s) and s.latest_version(REV, R1) == 1


def test_forged_copy_cannot_repair_the_database(s):
    b = s.bundle(REV, R1)
    b["printed_fields"]["owner"] = "Corrupt Buyer"
    with pytest.raises(PermissionError):
        s.repair(b)


# ---- log rules
def test_backdating_is_flagged(s):
    s.attack_backdate()
    assert kinds(s) == {"BACKDATED"}


def test_blocked_swap_is_public_and_owner_is_told(s):
    with pytest.raises(PermissionError):
        s.correct(REV, R2, dict(fields(s, R2), owner="Corrupt Buyer"), "typo fix")
    assert "BLOCKED_CHANGE" in kinds(s) and s.notices[-1]["record_id"] == R2


def test_every_high_risk_change_gets_its_own_alert(s):
    ok = {"deed_no": "D1", "owner_otp": True, "second_officer": "tehsildar_02"}
    for rid in (R1, R2):
        s.correct(REV, rid, dict(fields(s, rid), owner="Corrupt Buyer"), "typo fix", ok)
    assert len([a for a in s.monitors[1].alerts if a["kind"] == "HIGH_RISK_CHANGE"]) == 2


def test_duplicate_issue_is_refused_even_after_deletion(s):
    s.attack_delete(REV, R1)
    with pytest.raises(ValueError):
        s.issue(REV, R1, {"owner": "X"})


@pytest.mark.parametrize("old,new", [("Asha Patil", "Usha Patil"), ("Sanjay Jadhav", "Sanjana Jadhav"),
                                     ("आशा पाटील", "उषा पाटील")])
def test_similar_names_of_different_people_are_not_typos(old, new):
    assert not check({"owner": old}, {"owner": new}, "typo")["allowed"]


def test_real_typo_and_changed_marks():
    assert check({"owner": "Ravi Paatil"}, {"owner": "Ravi Patil"}, "typo")["risk"] == "LOW"
    assert not check({"cgpa_x100": 610}, {"cgpa_x100": 910}, "typo")["allowed"]


# ---- officer keys
def test_second_officer_must_be_a_real_other_officer(s):
    f = dict(fields(s), owner="New Owner")
    for bad in ("nobody", "talathi_01", "registrar_01"):
        with pytest.raises(PermissionError):
            s.correct(REV, R1, f, "typo", {"deed_no": "D", "owner_otp": True, "second_officer": bad})
    s.correct(REV, R1, f, "typo", {"deed_no": "D", "owner_otp": True, "second_officer": "tehsildar_02"})
    b = s.bundle(REV, R1)
    assert s.verify(b["printed_fields"], b)["officers"] == "signed by talathi_01 and tehsildar_02"


def test_key_rotation_keeps_old_records_valid(s):
    old = s.bundle(REV, R1)
    s.key_action("rotate", "talathi_01")
    assert s.verify(old["printed_fields"], old)["status"] == "green"
    s.issue(REV, "NEW-1", {"owner": "A"})
    b = s.bundle(REV, "NEW-1")
    assert s.verify(b["printed_fields"], b)["status"] == "green" and s.alerts() == []


def test_record_signed_with_revoked_key_is_red(s):
    s.key_action("revoke", "talathi_01")
    s.issue(REV, "NEW-1", {"owner": "A"})
    b = s.bundle(REV, "NEW-1")
    assert s.verify(b["printed_fields"], b)["status"] == "red" and "BAD_OFFICER_SIGNATURE" in kinds(s)


def test_stolen_key_entry_is_caught(s):
    s.attack_stolen_key()
    assert kinds(s) == {"KEY_MISUSE"}


# ---- versions, revocation, absence
def test_revoked_record_is_amber_old_and_new_paper_also_offline(s):
    old = s.bundle("EDU-MH", "DEG-MH-001")
    s.revoke("EDU-MH", "DEG-MH-001", "issued in error")
    new = s.bundle("EDU-MH", "DEG-MH-001")
    for b in (old, new):
        r = s.verify(b["printed_fields"], b, online=False)
        assert r["status"] == "amber" and "REVOKED" in r["reason"]


def test_proof_of_latest_version_and_of_absence(s):
    for rid, want in ((R1, "present"), ("NO-SUCH-RECORD", "absent")):
        r = s.lookup(REV, rid)
        root = r["checkpoint"]["map_root"]
        assert verify_map_proof(r["proof"], root) == want
        assert verify_map_proof(dict(r["proof"], record_id="OTHER"), root) != "present"
    lie = dict(s.lookup(REV, R1)["proof"], state=None)
    assert verify_map_proof(lie, s.latest_cp.map_root) == "invalid"


def test_stale_phone_lists_turn_amber(s):
    from saksi import verifier
    b = s.bundle(REV, R1)
    t = dict(s.trust(), saved_ms=time.time() * 1000 - 8 * 86_400_000)
    assert verifier.verify(b["printed_fields"], b, t)["status"] == "amber"


# ---- QR, other states, phones
@pytest.mark.parametrize("dept,rid", [(REV, R1), (REV, "712-PUNE-004"), ("EDU-MH", "DEG-MH-001")])
def test_qr_round_trip_fits_and_verifies(s, dept, rid):
    b = s.bundle(dept, rid)
    text = qr.pack(dict(b, proof=(b["proof"] + ["ab" * 32] * 17)[:17]))
    assert len(qr.b45decode(text[4:])) < 1500 and qr.make(text).version <= 30
    u = qr.unpack(qr.pack(b))
    assert s.verify(u["printed_fields"], u)["status"] == "green"
    assert s.verify(dict(u["printed_fields"], synthetic=False), u)["status"] == "red"


def test_other_states_record_verifies_only_with_its_keys(s):
    b_sys = SaksiSystem(origin="saksi.demo/state-b", depts=STATE_B)
    b = b_sys.bundle("REV-STB", "712-STB-001")
    assert s.verify(b["printed_fields"], b, online=False)["status"] == "red"
    s.others[b_sys.log.origin] = b_sys.trust()
    assert s.verify(b["printed_fields"], b, online=False)["status"] == "green"


def test_phone_exposes_split_view(s):
    assert s.share_checkpoint(s.latest_cp.to_dict())["consistent"]
    s.attack_split_view()
    n = len(s.alerts())
    assert s.share_checkpoint(s.forged_cp.to_dict())["consistent"] is False and len(s.alerts()) == n + 1


def test_system_keeps_working_after_split_view(s):
    s.attack_split_view()
    s.issue(REV, "NEW-1", {"owner": "A"})
    assert kinds(s) == {"SPLIT_VIEW"}


# ---- RTI and tenders
def test_rti_overdue_is_public_and_appeal_is_drafted(s):
    r = s.rti.report()
    assert [o["app_id"] for o in r["overdue"]] == ["APP-002"] and r["offices"]["Roads"]["late"] == 1
    assert "APP-002" in s.rti.appeal_draft("APP-002")
    with pytest.raises(ValueError):
        s.rti.appeal_draft("APP-001")
    later = dt.date.today() + dt.timedelta(days=60)
    assert len(s.rti.report(later)["overdue"]) == 2


def test_sealed_bids(s):
    t = s.tenders
    t.open("T1", "road")
    a, b = t.bid("T1", "A", 100), t.bid("T1", "B", 90)
    with pytest.raises(PermissionError):
        t.reveal("T1", "A", 100, a)
    t.close("T1")
    with pytest.raises(PermissionError):
        t.bid("T1", "C", 1)
    assert t.reveal("T1", "A", 80, a) is False          # bid changed after closing
    assert t.reveal("T1", "B", 90, b) is True
    assert t.status("T1")["lowest_bidder"] == "B" and t.status("T1")["problems"]


# ---- formats, evidence, saving
def test_credential_and_c2sp_checkpoint(s):
    c, keys = s.credential("EDU-MH", "DEG-MH-001"), s.trust()["officers"]
    assert vc.verify(c, keys)
    c["credentialSubject"]["cgpa_x100"] = 999
    assert not vc.verify(c, keys)
    text = s.checkpoint_note()
    ok = lambda x: note.check(x, s.log.origin, s.log.key.public_b64, s.witness_pubs)
    assert ok(text) and not ok(text.replace(f"\n{s.log.size}\n", f"\n{s.log.size + 1}\n", 1))


def test_evidence_pack_for_edited_and_deleted_records(s):
    s.attack_insider_edit()
    s.attack_delete()
    for dept, rid, want in ((REV, R1, "red"), ("RTI-PMC", "RTI-PMC-001", "deleted")):
        z = zipfile.ZipFile(io.BytesIO(s.evidence_pack(dept, rid)))
        assert json.loads(z.read("verification.json"))["status"] == want
        assert json.loads(z.read("alerts.json")) and b"DRAFT" in z.read("section_63_certificate_DRAFT.txt")


def test_paper_still_verifies_after_restart(tmp_path):
    a = SaksiSystem(data_dir=str(tmp_path))
    b, size = a.bundle(REV, R1), a.log.size
    again = SaksiSystem(data_dir=str(tmp_path))
    assert again.log.size == size and again.alerts() == []
    assert again.verify(b["printed_fields"], b)["status"] == "green"
    assert again.witnesses[0].last.size == size
    assert (tmp_path / "keys.json").stat().st_mode & 0o077 == 0


def test_no_personal_data_on_the_log(s):
    text = json.dumps(s.log.entries(), ensure_ascii=False)
    for d in s.depts.values():
        for r in d.all_latest():
            for k in ("owner", "student", "applicant", "holder"):
                assert k not in r["fields"] or r["fields"][k] not in text


def test_blind_attacks_are_always_caught():
    for seed in range(12):
        s = SaksiSystem(seed=seed)
        s.attack_blind()
        assert s.alerts(), s.reveal_blind()


def test_remote_witness_checks_history_and_remembers(tmp_path, s):
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient
    from saksi.remote_witness import make_app
    app = TestClient(make_app("Court", s.log.key.public_b64, str(tmp_path)))
    send = lambda c, cp, p: c.post("/cosign", json={"checkpoint": cp.to_dict(), "proof": p}).json()
    assert send(app, s.log.checkpoint(), [])["signature"]
    forged = SaksiSystem(log_key=s.log.key, seed=99, records_per_dept=9)
    again = TestClient(make_app("Court", s.log.key.public_b64, str(tmp_path)))       # restarted
    assert send(again, forged.log.checkpoint(), [])["refusal"]["kind"] == "HISTORY_REWRITTEN"
