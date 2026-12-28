from saksi.log import TransparencyLog, Checkpoint
from saksi.witness import Witness
from saksi.monitor import Monitor
from saksi import change_check


def network():
    log = TransparencyLog()
    ws = [Witness(n, log.key.public_b64) for n in ["court", "cag", "state_b"]]
    pubs = {w.name: w.key.public_b64 for w in ws}
    return log, ws, pubs


def publish(log, ws):
    cp = log.checkpoint()
    for w in ws:
        old = w.last.size if w.last else 0
        sig, _ = w.cosign(cp, log.consistency_proof(old) if old else [])
        if sig:
            cp.witness_sigs[w.name] = sig
    return cp


def test_witnesses_cosign_honest_growth():
    log, ws, pubs = network()
    log.append({"n": 1})
    cp1 = publish(log, ws)
    log.append({"n": 2})
    cp2 = publish(log, ws)
    assert len(cp1.witness_sigs) == 3 and len(cp2.witness_sigs) == 3


def test_witness_refuses_rewritten_history():
    log, ws, pubs = network()
    for i in range(4):
        log.append({"n": i})
    publish(log, ws)
    forged = TransparencyLog(key=log.key)      # same log key, rebuilt history
    for i in range(5):
        forged.append({"n": i if i != 1 else 99})
    cp = forged.checkpoint()
    sig, refusal = ws[0].cosign(cp, forged.consistency_proof(4))
    assert sig is None and refusal["kind"] == "HISTORY_REWRITTEN"


def test_monitor_needs_quorum_and_detects_rewrite():
    log, ws, pubs = network()
    m = Monitor("auditor", log.key.public_b64, pubs)
    log.append({"n": 1})
    assert m.observe(publish(log, ws), []) == []
    bad = log.checkpoint()                     # no witness signatures
    assert m.observe(bad, [])[0]["kind"] == "BAD_CHECKPOINT"


def test_stale_log_alert():
    log, ws, pubs = network()
    m = Monitor("auditor", log.key.public_b64, pubs, max_age_ms=1000)
    log.append({"n": 1})
    cp = publish(log, ws)
    alerts = m.observe(cp, [], now_ms=cp.timestamp_ms + 5000)
    assert alerts[0]["kind"] == "STALE_LOG"


def test_split_view_by_gossip():
    log, ws, pubs = network()
    a = Monitor("auditor", log.key.public_b64, pubs)
    b = Monitor("court_monitor", log.key.public_b64, pubs)
    log.append({"n": 1})
    a.last = publish(log, ws)
    other = TransparencyLog(key=log.key)
    other.append({"n": 2})
    cp = other.checkpoint()
    b.last = Checkpoint(cp.origin, cp.size, cp.root, cp.timestamp_ms, cp.log_sig)
    assert a.gossip(b, log.consistency_proof)[0]["kind"] == "SPLIT_VIEW"


def test_change_check_categories():
    old = {"owner": "Asha Paatil", "survey_no": "42", "area_are": 100}
    typo = change_check.check(old, dict(old, owner="Asha Patil"), "spelling typo")
    assert typo["risk"] == "LOW" and typo["allowed"]
    swap = change_check.check(old, dict(old, owner="Ravi Shinde"), "clerical typo fix u/s 155")
    assert swap["risk"] == "HIGH" and swap["category"] == "swap" and not swap["allowed"]
    transfer = change_check.check(old, dict(old, owner="Ravi Shinde"), "sale",
                                  {"deed_no": "D-1", "owner_otp": True})
    assert transfer["risk"] == "MEDIUM" and transfer["allowed"]
    marathi = change_check.check({"owner": "आशा पाटील"}, {"owner": "आशा  पाटील"}, "typo")
    assert marathi["risk"] == "LOW"
