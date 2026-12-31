"""Checkpoints in the C2SP text formats (tlog-checkpoint, signed-note, tlog-cosignature),
so existing transparency-log tools can read them. Internally SaKSI signs the JSON form in log.py.
"""
from __future__ import annotations

import base64
import hashlib

from .keys import KeyPair, b64, unb64, verify


def body(cp) -> str:
    text = f"{cp.origin}\n{cp.size}\n{base64.b64encode(bytes.fromhex(cp.root)).decode()}\n"
    return text + (f"map {cp.map_root}\n" if cp.map_root else "")


def note_key_id(name: str, alg: int, public_b64: str) -> bytes:
    return hashlib.sha256(name.encode() + b"\n" + bytes([alg]) + unb64(public_b64)).digest()[:4]


def _line(name: str, blob: bytes) -> str:
    return f"\u2014 {name} {base64.b64encode(blob).decode()}\n"


def _cosign_msg(text: str, ts: int) -> bytes:
    return f"cosignature/v1\ntime {ts}\n{text}".encode()


def render(cp, log_key: KeyPair, witnesses: dict[str, KeyPair]) -> str:
    text, ts = body(cp), cp.timestamp_ms // 1000
    out = text + "\n" + _line(cp.origin, note_key_id(cp.origin, 1, log_key.public_b64) + unb64(log_key.sign(text.encode())))
    for name, key in witnesses.items():
        out += _line(name, note_key_id(name, 4, key.public_b64) + ts.to_bytes(8, "big")
                     + unb64(key.sign(_cosign_msg(text, ts))))
    return out


def check(note: str, origin: str, log_pub: str, witness_pubs: dict[str, str], quorum: int = 2) -> bool:
    try:
        text, sigs = note.split("\n\n", 1)
        text += "\n"
        log_ok, good = False, set()
        for line in sigs.splitlines():
            _, name, enc = line.split(" ")
            raw = base64.b64decode(enc)
            if name == origin and raw[:4] == note_key_id(name, 1, log_pub):
                log_ok = verify(log_pub, text.encode(), b64(raw[4:]))
            elif name in witness_pubs and raw[:4] == note_key_id(name, 4, witness_pubs[name]):
                if verify(witness_pubs[name], _cosign_msg(text, int.from_bytes(raw[4:12], "big")), b64(raw[12:])):
                    good.add(name)
        return text.split("\n")[0] == origin and log_ok and len(good) >= quorum
    except (ValueError, IndexError):
        return False
