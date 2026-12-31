"""Sealed-bid tenders (commit, then reveal).

Before the deadline a bidder logs only SHA-256(bid + secret nonce). After the tender closes, the bid and
nonce are revealed and must match. "Before the deadline" means before the close entry in the log, so
nobody can add or change a bid later, and nobody can read a bid early.
"""
from __future__ import annotations

import hashlib
import secrets

from .canon import canonical


def commitment(tender_id: str, bidder_id: str, amount: int, nonce: str) -> str:
    return hashlib.sha256(canonical({"tender": tender_id, "bidder": bidder_id,
                                     "amount": amount, "nonce": nonce})).hexdigest()


class TenderDesk:
    def __init__(self, dept, log) -> None:
        self.dept, self.log = dept, log

    def _add(self, kind: str, tender_id: str, **extra) -> int:
        return self.dept.append_signed({"type": kind, "dept": self.dept.code, "tender_id": tender_id, **extra})

    def status(self, tender_id: str) -> dict:
        """Rebuilt from the public log only."""
        out = {"tender_id": tender_id, "open": False, "closed_at": None, "bids": {}, "problems": []}
        for e in self.log.entries():
            b, i = e["body"], e["index"]
            if b.get("tender_id") != tender_id:
                continue
            if b["type"] == "tender_open":
                out["open"], out["work"] = True, b["work"]
            elif b["type"] == "tender_close":
                out["open"], out["closed_at"] = False, i
            elif b["type"] == "bid_commit":
                if out["closed_at"] is not None:
                    out["problems"].append(f"{b['bidder_id']}: bid added after closing (entry #{i})")
                elif b["bidder_id"] in out["bids"]:
                    out["problems"].append(f"{b['bidder_id']}: second bid ignored (entry #{i})")
                else:
                    out["bids"][b["bidder_id"]] = {"commitment": b["commitment"], "amount": None}
            elif b["type"] == "bid_reveal":
                bid = out["bids"].get(b["bidder_id"])
                if bid and out["closed_at"] is not None and \
                        commitment(tender_id, b["bidder_id"], b["amount"], b["nonce"]) == bid["commitment"]:
                    bid["amount"] = b["amount"]
                else:
                    out["problems"].append(f"{b['bidder_id']}: revealed bid does not match the sealed bid (entry #{i})")
        valid = {k: v["amount"] for k, v in out["bids"].items() if v["amount"] is not None}
        out["lowest_bidder"] = min(valid, key=valid.get) if valid else None
        return out

    def open(self, tender_id: str, work: str) -> int:
        s = self.status(tender_id)
        if s["open"] or s["closed_at"] is not None:
            raise ValueError(f"{tender_id} already exists")
        return self._add("tender_open", tender_id, work=work)

    def bid(self, tender_id: str, bidder_id: str, amount: int) -> str:
        """Returns the nonce. The BIDDER keeps it; the department never sees the amount before closing."""
        s = self.status(tender_id)
        if not s["open"]:
            raise PermissionError(f"{tender_id} is not open for bids")
        if bidder_id in s["bids"]:
            raise ValueError(f"{bidder_id} has already bid")
        nonce = secrets.token_hex(16)
        self._add("bid_commit", tender_id, bidder_id=bidder_id,
                  commitment=commitment(tender_id, bidder_id, amount, nonce))
        return nonce

    def close(self, tender_id: str) -> int:
        if not self.status(tender_id)["open"]:
            raise PermissionError(f"{tender_id} is not open")
        return self._add("tender_close", tender_id)

    def reveal(self, tender_id: str, bidder_id: str, amount: int, nonce: str) -> bool:
        """Logs the reveal even when it is wrong: a changed bid becomes evidence."""
        if self.status(tender_id)["closed_at"] is None:
            raise PermissionError("bids are revealed only after the tender closes")
        self._add("bid_reveal", tender_id, bidder_id=bidder_id, amount=amount, nonce=nonce)
        bid = self.status(tender_id)["bids"].get(bidder_id)
        return bool(bid and commitment(tender_id, bidder_id, amount, nonce) == bid["commitment"])
