import sqlite3
import pytest

from saksi.log import TransparencyLog, check_checkpoint_sigs
from saksi import merkle
from saksi.keys import KeyPair


def test_append_and_prove():
    log = TransparencyLog()
    for i in range(7):
        log.append({"n": i})
    cp = log.checkpoint()
    proof = [bytes.fromhex(h) for h in log.inclusion_proof(3)]
    leaf = bytes.fromhex(log.entries(3)[0]["leaf_hash"])
    assert merkle.verify_inclusion(3, cp.size, leaf, proof, bytes.fromhex(cp.root))


def test_append_only_enforced_by_database():
    log = TransparencyLog()
    log.append({"n": 1})
    with pytest.raises(sqlite3.DatabaseError):
        log.db.execute("UPDATE entries SET body='{}' WHERE idx=0")
    with pytest.raises(sqlite3.DatabaseError):
        log.db.execute("DELETE FROM entries")


def test_checkpoint_needs_witness_quorum():
    log = TransparencyLog()
    log.append({"n": 1})
    ws = {n: KeyPair(n) for n in ["court", "cag", "state_b"]}
    pubs = {n: k.public_b64 for n, k in ws.items()}
    cp = log.checkpoint()
    assert not check_checkpoint_sigs(cp, log.key.public_b64, pubs)[0]
    cp.witness_sigs["court"] = ws["court"].sign(cp.message())
    assert not check_checkpoint_sigs(cp, log.key.public_b64, pubs)[0]
    cp.witness_sigs["cag"] = ws["cag"].sign(cp.message())
    assert check_checkpoint_sigs(cp, log.key.public_b64, pubs)[0]


def test_canonical_nfc():
    from saksi.canon import canonical
    import unicodedata
    word = "पाटील"
    assert canonical({"a": unicodedata.normalize("NFD", word)}) == canonical({"a": word})
