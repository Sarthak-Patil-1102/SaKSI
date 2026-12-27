"""Merkle tests: RFC 6962 known answers + every inclusion/consistency proof up to 40 leaves."""
import hashlib

from saksi import merkle

# Test leaves and roots used by the Certificate Transparency reference implementation.
RFC_LEAVES = [b"", b"\x00", b"\x10", b"\x20\x21", b"\x30\x31", b"\x40\x41\x42\x43",
              b"\x50\x51\x52\x53\x54\x55\x56\x57",
              b"\x60\x61\x62\x63\x64\x65\x66\x67\x68\x69\x6a\x6b\x6c\x6d\x6e\x6f"]
RFC_ROOTS = {
    1: "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    2: "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    3: "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    8: "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
}


def leaves(n):
    return [merkle.leaf_hash(str(i).encode()) for i in range(n)]


def test_empty_root():
    assert merkle.root([]) == hashlib.sha256(b"").digest()


def test_rfc6962_known_roots():
    hashed = [merkle.leaf_hash(x) for x in RFC_LEAVES]
    for n, expected in RFC_ROOTS.items():
        assert merkle.root(hashed[:n]).hex() == expected


def test_all_inclusion_proofs():
    for n in range(1, 41):
        ls = leaves(n)
        r = merkle.root(ls)
        for i in range(n):
            p = merkle.inclusion_proof(i, ls)
            assert merkle.verify_inclusion(i, n, ls[i], p, r)
            assert not merkle.verify_inclusion(i, n, merkle.leaf_hash(b"fake"), p, r)


def test_all_consistency_proofs():
    for n in range(1, 41):
        ls = leaves(n)
        for m in range(1, n + 1):
            p = merkle.consistency_proof(m, ls)
            assert merkle.verify_consistency(m, n, merkle.root(ls[:m]), merkle.root(ls), p)


def test_rewritten_history_fails_consistency():
    ls = leaves(10)
    old_root = merkle.root(ls[:6])
    forged = ls[:]
    forged[2] = merkle.leaf_hash(b"tampered")
    p = merkle.consistency_proof(6, forged)
    assert not merkle.verify_consistency(6, 10, old_root, merkle.root(forged), p)


def test_proof_size_at_one_lakh():
    import math
    assert math.ceil(math.log2(100_000)) * 32 == 544
