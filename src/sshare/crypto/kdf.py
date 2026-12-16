"""KDF implementations: HKDF-SHA256 and scrypt (T4).

- HKDF: for inputs that are ALREADY random (a master key, a DH shared secret).
  It splits one key into several independent keys via different ``info``.
- scrypt: for passwords (low entropy). Deliberately slow and memory-hard, so
  offline brute force is expensive.

Only wraps ``cryptography``. Never implement HKDF or scrypt yourself.

D2 TODO: implement the methods marked TODO. Tests: tests/test_d2_primitives.py
"""

from __future__ import annotations

from cryptography.hazmat.primitives import hashes  # noqa: F401
from cryptography.hazmat.primitives.kdf.hkdf import HKDF  # noqa: F401
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt  # noqa: F401

from sshare.crypto.interfaces import KDF, PasswordKDF

MIN_SCRYPT_N = 2**14  # same floor as config.py


class HkdfSha256(KDF):
    """HKDF with SHA-256 (RFC 5869)."""

    name = "HKDF-SHA256"

    def derive(
        self, ikm: bytes, *, salt: bytes | None, info: bytes, length: int
    ) -> bytes:
        """Return ``length`` bytes derived from ``ikm``.

        Different ``info`` -> independent keys (that is the whole point).
        ``salt=None`` is allowed (RFC 5869 then uses a zero-filled salt).
        """
        raise NotImplementedError("TODO D2")


class ScryptKDF(PasswordKDF):
    """scrypt (RFC 7914) with parameters fixed at construction time."""

    name = "scrypt"

    def __init__(self, n: int = 2**15, r: int = 8, p: int = 1) -> None:
        """Store n, r, p.

        Raise ValueError unless n is a power of 2 and n >= MIN_SCRYPT_N,
        r >= 1, p >= 1 (same rules as config.py; reject bool).
        """
        raise NotImplementedError("TODO D2")

    def derive(self, password: str, salt: bytes, length: int = 32) -> bytes:
        """Return scrypt(password encoded as UTF-8, salt, n, r, p, length).

        (The salt length is checked by the caller, see keyprotect.py: the RFC
        test vector uses a 14-byte salt.)
        """
        raise NotImplementedError("TODO D2")

    def params(self) -> dict[str, int | str]:
        """Return {"name": "scrypt", "n": ..., "r": ..., "p": ...}."""
        raise NotImplementedError("TODO D2")


__all__ = ["HkdfSha256", "ScryptKDF", "MIN_SCRYPT_N"]
