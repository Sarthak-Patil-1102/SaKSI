"""QR payload: everything a phone needs to check a paper record with no internet.

Layout: "SK1:" + base45( 2-byte length | zlib(JSON head) | raw bytes )
Hashes, salts and signatures travel as raw bytes, not hex, which keeps the code scannable.
Only 2 witness signatures are carried, because 2 of 3 is the rule.
web/qr.js decodes exactly the same format.
"""
from __future__ import annotations

import io
import json
import zlib

import segno

from .canon import canonical
from .keys import b64, unb64

ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"


def b45encode(data: bytes) -> str:
    out = []
    for i in range(0, len(data) - 1, 2):
        n = data[i] * 256 + data[i + 1]
        out += [ALPHABET[n % 45], ALPHABET[n // 45 % 45], ALPHABET[n // 2025]]
    if len(data) % 2:
        out += [ALPHABET[data[-1] % 45], ALPHABET[data[-1] // 45]]
    return "".join(out)


def b45decode(s: str) -> bytes:
    v, out = [ALPHABET.index(c) for c in s], bytearray()
    for i in range(0, len(v), 3):
        c = v[i:i + 3]
        if len(c) == 1:
            raise ValueError("bad base45 length")
        n = c[0] + c[1] * 45 + (c[2] * 2025 if len(c) == 3 else 0)
        if n > (65535 if len(c) == 3 else 255):
            raise ValueError("bad base45 value")
        out += n.to_bytes(2 if len(c) == 3 else 1, "big")
    return bytes(out)


def pack(bundle: dict) -> str:
    cp, meta = bundle["checkpoint"], dict(bundle["meta"])
    names = sorted(cp["witness_sigs"])[:2]
    prev, sigs = meta.pop("prev_leaf", None), [k for k in ("officer_sig", "second_sig") if k in meta]
    hidden = bundle.get("hidden") or {}
    blob = b"".join(bytes.fromhex(bundle["salts"][k]) for k in sorted(bundle["printed_fields"]))
    blob += b"".join(bytes.fromhex(hidden[k]) for k in sorted(hidden))
    blob += bytes.fromhex(cp["root"]) + unb64(cp["log_sig"])
    blob += b"".join(unb64(cp["witness_sigs"][n]) for n in names)
    blob += b"".join(unb64(meta.pop(k)) for k in sigs)
    blob += bytes.fromhex(cp.get("map_root", "")) + bytes.fromhex(prev or "")
    blob += b"".join(bytes.fromhex(h) for h in bundle["proof"])
    head = canonical({**({"h": sorted(hidden)} if hidden else {}), "f": bundle["printed_fields"], "m": meta, "i": bundle["index"], "o": cp["origin"],
                      "n": cp["size"], "t": cp["timestamp_ms"], "w": names, "g": sigs,
                      "x": [bool(cp.get("map_root")), bool(prev)]})
    z = zlib.compress(head, 9)
    return "SK1:" + b45encode(len(z).to_bytes(2, "big") + z + blob)


def unpack(text: str) -> dict:
    if not text.startswith("SK1:"):
        raise ValueError("not a SaKSI record QR")
    data = b45decode(text[4:])
    n = int.from_bytes(data[:2], "big")
    d = zlib.decompressobj()
    raw = d.decompress(data[2:2 + n], 65536)           # size cap: a QR cannot expand into a huge document
    h, r = json.loads(raw), io.BytesIO(data[2 + n:])

    def take(k):
        b = r.read(k)
        if len(b) != k:
            raise ValueError("QR data is incomplete")
        return b
    salts = {k: take(16).hex() for k in sorted(h["f"])}
    hidden = {k: take(32).hex() for k in h.get("h", [])}
    root, log_sig = take(32).hex(), b64(take(64))
    wit = {w: b64(take(64)) for w in h["w"]}
    meta = dict(h["m"])
    for k in h["g"]:
        meta[k] = b64(take(64))
    map_root = take(32).hex() if h["x"][0] else ""
    meta["prev_leaf"] = take(32).hex() if h["x"][1] else None
    rest = r.read()
    if len(rest) % 32:
        raise ValueError("QR data is incomplete")
    return {"v": 1, "printed_fields": h["f"], "salts": salts, **({"hidden": hidden} if hidden else {}), "meta": meta, "index": h["i"],
            "proof": [rest[i:i + 32].hex() for i in range(0, len(rest), 32)],
            "checkpoint": {"origin": h["o"], "size": h["n"], "root": root, "timestamp_ms": h["t"],
                           "log_sig": log_sig, "witness_sigs": wit, "map_root": map_root}}


def pack_json(prefix: str, obj: dict) -> str:
    """Small signed lists (trusted keys, checkpoints) as a QR."""
    return prefix + b45encode(zlib.compress(canonical(obj), 9))


def make(text: str) -> segno.QRCode:
    return segno.make_qr(text, error="l", boost_error=False)


def svg(text: str) -> bytes:
    buf = io.BytesIO()
    make(text).save(buf, kind="svg", scale=4, border=4, dark="#000", light="#fff")
    return buf.getvalue()
