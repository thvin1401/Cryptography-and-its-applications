"""Hasher implementation: SHA-256 (T3).

D2 TODO: implement ``Sha256.digest``. Tests: tests/test_d2_primitives.py
"""

from __future__ import annotations

import hashlib  # noqa: F401  (you will need it)

from sshare.crypto.interfaces import Hasher


class Sha256(Hasher):
    """SHA-256 through ``hashlib`` (never a hand-written hash)."""

    name = "SHA-256"
    digest_size = 32

    def digest(self, data: bytes) -> bytes:
        """Return SHA-256(data), 32 bytes."""
        raise NotImplementedError("TODO D2")


__all__ = ["Sha256"]
