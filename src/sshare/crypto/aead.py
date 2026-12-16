"""AEAD implementation: AES-256-GCM (T2, T4).

Only wraps ``cryptography``'s AESGCM. Never implement AES or GCM yourself.

D2 TODO: implement ``encrypt`` and ``decrypt``. Tests: tests/test_d2_primitives.py
"""

from __future__ import annotations

from cryptography.exceptions import InvalidTag  # noqa: F401  (you will need it)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: F401

from sshare.crypto.interfaces import AEAD, DecryptionError  # noqa: F401


class AES256GCM(AEAD):
    """AES-256 in GCM mode: 32-byte key, 12-byte nonce, 16-byte tag."""

    name = "AES-256-GCM"
    key_size = 32
    nonce_size = 12
    tag_size = 16

    def encrypt(
        self, key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b""
    ) -> bytes:
        """Return ciphertext || tag.

        Raise ValueError if len(key) != key_size or len(nonce) != nonce_size
        (a wrong size is a programming bug, not an attack).
        """
        raise NotImplementedError("TODO D2")

    def decrypt(
        self, key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b""
    ) -> bytes:
        """Return the plaintext, or raise DecryptionError.

        Same size checks as ``encrypt`` (ValueError). Wrong key, wrong nonce,
        wrong aad or any modified byte -> DecryptionError. Never let
        ``InvalidTag`` escape: callers must only ever see our own error type.
        """
        raise NotImplementedError("TODO D2")


__all__ = ["AES256GCM"]
