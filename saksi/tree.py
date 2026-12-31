"""The same RFC 6962 tree as merkle.py, but it remembers finished subtrees.

merkle.py is the simple reference. This class gives identical roots and proofs (see tests/test_scale.py)
while touching only about log2(n) hashes, so a log with 1 lakh+ entries stays fast.
"""
from __future__ import annotations

from .merkle import node_hash


class CachedTree:
    def __init__(self, leaves: list[bytes] = ()) -> None:
        self.levels: list[list[bytes]] = [[]]        # levels[k][i] = root of the full subtree of 2^k leaves
        for leaf in leaves:
            self.append(leaf)

    def __len__(self) -> int:
        return len(self.levels[0])

    def append(self, leaf: bytes) -> None:
        self.levels[0].append(leaf)
        k = 0
        while len(self.levels[k]) % 2 == 0:
            if k + 1 == len(self.levels):
                self.levels.append([])
            self.levels[k + 1].append(node_hash(self.levels[k][-2], self.levels[k][-1]))
            k += 1

    def _root(self, lo: int, hi: int) -> bytes:
        n = hi - lo
        k = n.bit_length() - 1
        if n == 1 << k and lo % n == 0:
            return self.levels[k][lo >> k]
        m = lo + (1 << (n - 1).bit_length() - 1)
        return node_hash(self._root(lo, m), self._root(m, hi))

    def root(self, size: int) -> bytes:
        return self._root(0, size)

    def inclusion_proof(self, index: int, size: int) -> list[bytes]:
        if not 0 <= index < size <= len(self):
            raise IndexError(index)
        lo, hi, path = 0, size, []
        while hi - lo > 1:
            m = lo + (1 << (hi - lo - 1).bit_length() - 1)
            if index < m:
                path.append(self._root(m, hi))
                hi = m
            else:
                path.append(self._root(lo, m))
                lo = m
        return path[::-1]

    def consistency_proof(self, old: int, size: int) -> list[bytes]:
        if not 0 < old <= size <= len(self):
            raise ValueError("sizes out of range")
        if old == size:
            return []
        lo, hi, whole, path = 0, size, True, []
        while old != hi:
            m = lo + (1 << (hi - lo - 1).bit_length() - 1)
            if old <= m:
                path.append(self._root(m, hi))
                hi = m
            else:
                path.append(self._root(lo, m))
                lo, whole = m, False
        if not whole:
            path.append(self._root(lo, hi))
        return path[::-1]
