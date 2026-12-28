"""Salted, per-field hashing of a record.

field_hash = SHA-256( canonical({"f": field_name, "s": salt, "v": value}) )

- The salt is random and stays with the record (on paper / in the QR), never in the public log.
  Without it, nobody can guess a short value (a name, a survey number) by hashing guesses.
- One hash PER FIELD lets the auditor say WHICH field changed without revealing its content.
"""
from __future__ import annotations

import hashlib
import secrets

from .canon import canonical


def new_salts(fields: dict) -> dict:
    return {k: secrets.token_hex(16) for k in fields}


def field_hash(name: str, value, salt: str) -> str:
    return hashlib.sha256(canonical({"f": name, "s": salt, "v": value})).hexdigest()


def field_hashes(fields: dict, salts: dict) -> dict:
    return {k: field_hash(k, v, salts[k]) for k, v in fields.items()}


def changed_fields(a: dict, b: dict) -> list[str]:
    """Names of fields whose hashes differ between two field-hash maps."""
    return sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))
