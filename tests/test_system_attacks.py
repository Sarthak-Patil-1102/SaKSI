"""End-to-end: every attack in the demo must be caught, and honest use must stay green."""
from saksi.system import SaksiSystem


def kinds(alerts):
    return {a["kind"] for a in alerts}


def test_honest_run_has_no_alerts():
    s = SaksiSystem()
    for _ in range(3):
        s.publish()
    assert s.alerts() == []
    assert len(s.latest_cp.witness_sigs) == 3


def test_paper_verifies_green_offline_and_online():
    s = SaksiSystem()
    b = s.bundle("REV-PUNE", "712-PUNE-001")
    assert s.verify(b["printed_fields"], b, online=False)["status"] == "green"
    assert s.verify(b["printed_fields"], b, online=True)["status"] == "green"


def test_forged_paper_is_red():
    s = SaksiSystem()
    b = s.bundle("REV-PUNE", "712-PUNE-001")
    fake = dict(b["printed_fields"], owner="Corrupt Buyer")
    assert s.verify(fake, b)["status"] == "red"


def test_copied_qr_on_other_record_is_red():
    s = SaksiSystem()
    real = s.bundle("REV-PUNE", "712-PUNE-001")
    other = s.bundle("REV-PUNE", "712-PUNE-002")["printed_fields"]
    assert s.verify(other, real)["status"] == "red"


def test_insider_db_edit_caught_by_auditor():
    s = SaksiSystem()
    alerts = s.attack_insider_edit()
    assert alerts and alerts[0]["kind"] == "DB_TAMPERED" and alerts[0]["fields"] == ["owner"]


def test_rewrite_history_refused_by_witnesses():
    s = SaksiSystem()
    out = s.attack_rewrite_history()
    assert len(out) == 3 and kinds(out) == {"HISTORY_REWRITTEN"}


def test_split_view_caught_even_with_two_colluding_witnesses():
    s = SaksiSystem()
    assert kinds(s.attack_split_view()) == {"SPLIT_VIEW"}


def test_frozen_log_goes_stale():
    s = SaksiSystem(max_age_ms=0)
    s.attack_freeze(True)
    import time; time.sleep(0.01)
    s.publish()
    assert "STALE_LOG" in kinds(s.alerts())


def test_one_witness_offline_still_works_two_offline_does_not_advance():
    s = SaksiSystem()
    s.set_witness_online("Court", False)
    s.issue("EDU-MH", "DEG-MH-099", {"student": "Test Student", "university": "Imaginary Institute of Technology",
                                     "degree": "B.Tech (CSE)", "year": 2026, "cgpa_x100": 800, "synthetic": True})
    assert s.latest_cp.size == s.log.size
    s.set_witness_online("CAG", False)
    s.issue("EDU-MH", "DEG-MH-100", {"student": "Test Two", "university": "Imaginary Institute of Technology",
                                     "degree": "B.Tech (CSE)", "year": 2026, "cgpa_x100": 700, "synthetic": True})
    assert s.latest_cp.size == s.log.size - 1      # no quorum -> checkpoint not accepted


def test_correction_v2_and_old_paper_amber():
    s = SaksiSystem()
    old = s.bundle("REV-PUNE", "712-PUNE-001")
    f = dict(old["printed_fields"], area_are=old["printed_fields"]["area_are"] + 1)
    rec = s.correct("REV-PUNE", "712-PUNE-001", f, "area re-measured")
    assert rec["version"] == 2
    assert s.verify(old["printed_fields"], old, online=True)["status"] == "amber"
    assert s.alerts() == []


def test_swap_disguised_as_typo_is_blocked_and_flagged():
    s = SaksiSystem()
    old = s.bundle("REV-PUNE", "712-PUNE-001")["printed_fields"]
    import pytest
    with pytest.raises(PermissionError):
        s.correct("REV-PUNE", "712-PUNE-001", dict(old, owner="Corrupt Buyer"), "typo fix u/s 155")
    s.correct("REV-PUNE", "712-PUNE-001", dict(old, owner="Corrupt Buyer"), "typo fix u/s 155",
              approvals={"deed_no": "X", "owner_otp": True, "second_officer": "tehsildar_02"})
    assert "HIGH_RISK_CHANGE" in kinds(s.alerts())
