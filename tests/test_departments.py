import random

from saksi.log import TransparencyLog
from saksi.departments import Department, fake_712
from saksi.auditor import audit
from saksi.records import field_hashes


def setup():
    log = TransparencyLog()
    rev = Department("REV-PUNE", "Revenue, Pune", "7/12", log.append, "talathi_01")
    rng = random.Random(42)
    for i in range(5):
        rev.issue(f"712-PUNE-{i:03d}", fake_712(rng, i))
    return log, rev


def test_public_log_has_no_personal_data():
    log, rev = setup()
    body = log.entry(0)
    assert "fields" not in body and "salts" not in body
    assert rev.latest("712-PUNE-000")["fields"]["owner"] not in str(body)


def test_honest_db_passes_audit():
    log, rev = setup()
    assert audit(rev, log) == []


def test_insider_edit_is_caught_with_field_name():
    log, rev = setup()
    rev.insider_edit("712-PUNE-002", "owner", "Corrupt Buyer")
    alerts = audit(rev, log)
    assert len(alerts) == 1 and alerts[0]["fields"] == ["owner"]


def test_correction_is_linked_new_version():
    log, rev = setup()
    old = rev.latest("712-PUNE-001")
    new = dict(old["fields"], area_are=old["fields"]["area_are"] + 1)
    rec = rev.correct("712-PUNE-001", new, "area re-measured", prev_leaf="abc")
    assert rec["version"] == 2
    assert log.entry(rec["log_index"])["prev_leaf"] == "abc"
    assert audit(rev, log) == []


def test_salts_hide_values():
    f = {"owner": "Asha Patil"}
    assert field_hashes(f, {"owner": "a" * 32}) != field_hashes(f, {"owner": "b" * 32})
