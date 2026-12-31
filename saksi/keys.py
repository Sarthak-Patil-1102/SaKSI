"""Ed25519 signing helpers (standard library from `cryptography`, no home-made crypto)."""
from __future__ import annotations

import base64

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def unb64(s: str) -> bytes:
    return base64.b64decode(s)


class KeyPair:
    def __init__(self, name: str, private: Ed25519PrivateKey | None = None) -> None:
        self.name = name
        self._priv = private or Ed25519PrivateKey.generate()

    @property
    def public_b64(self) -> str:
        raw = self._priv.public_key().public_bytes(serialization.Encoding.Raw,
                                                   serialization.PublicFormat.Raw)
        return b64(raw)

    def private_b64(self) -> str:
        """Raw private key, only for saving to the local (git-ignored) data folder."""
        return b64(self._priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                            serialization.NoEncryption()))

    @classmethod
    def from_private_b64(cls, name: str, private: str) -> "KeyPair":
        return cls(name, Ed25519PrivateKey.from_private_bytes(unb64(private)))

    def sign(self, msg: bytes) -> str:
        return b64(self._priv.sign(msg))


def verify(public_b64: str, msg: bytes, sig_b64: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(unb64(public_b64)).verify(unb64(sig_b64), msg)
        return True
    except (InvalidSignature, ValueError):
        return False
