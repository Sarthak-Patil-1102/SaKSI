"""Canonical encoding: the same record must always produce the same bytes (and hash),
even with Marathi / Hindi text.

- Every string is Unicode-NFC normalised (so the same Devanagari word typed two ways matches).
- Keys are sorted, no spaces, UTF-8, integers only (no floats). This is the JCS (RFC 8785)
  subset we use; the browser verifier (web/verify.js) does exactly the same.
"""
from __future__ import annotations

import json
import unicodedata


def _nfc(obj):
    if isinstance(obj, str):
        return unicodedata.normalize("NFC", obj)
    if isinstance(obj, dict):
        return {_nfc(k): _nfc(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_nfc(v) for v in obj]
    if isinstance(obj, float):
        raise TypeError("use integers, not floats, in logged data")
    return obj


def canonical(obj) -> bytes:
    return json.dumps(_nfc(obj), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
