"""The fast tree must match the simple reference, and an independent library, exactly."""
import pytest

from saksi import merkle
from saksi.log import TransparencyLog
from saksi.tree import CachedTree

LEAVES = [merkle.leaf_hash(str(i).encode()) for i in range(70)]


def test_cached_tree_matches_reference_for_every_size():
    t = CachedTree(LEAVES)
    for n in range(1, 71):
        assert t.root(n) == merkle.root(LEAVES[:n])
        for i in range(n):
            assert t.inclusion_proof(i, n) == merkle.inclusion_proof(i, LEAVES[:n])
        for old in range(1, n + 1):
            assert t.consistency_proof(old, n) == merkle.consistency_proof(old, LEAVES[:n])


def test_matches_pymerkle():
    pymerkle = pytest.importorskip("pymerkle")
    t, ours = pymerkle.InmemoryTree(algorithm="sha256"), CachedTree()
    for i in range(70):
        t.append_entry(str(i).encode())
        ours.append(LEAVES[i])
        root = t.get_root() if hasattr(t, "get_root") else t.get_state()
        assert ours.root(i + 1) == root


def test_signatures_match_pynacl():
    signing = pytest.importorskip("nacl.signing")
    from saksi.keys import KeyPair, unb64
    k = KeyPair("x")
    signing.VerifyKey(unb64(k.public_b64)).verify(b"hello", unb64(k.sign(b"hello")))


def test_log_reloads_from_disk(tmp_path):
    a = TransparencyLog(str(tmp_path / "l.db"))
    for i in range(9):
        a.append({"n": i})
    assert TransparencyLog(str(tmp_path / "l.db"), key=a.key).root() == a.root()
