"""Crypto interfaces (spec 3.7).

Everything outside ``sshare.crypto`` depends only on these abstractions, never on
a concrete algorithm. A *suite* (see ``suites.py``) bundles one implementation of
each interface. Concrete implementations arrive in D2 (AEAD, KDF, PasswordKDF,
Hasher) and D4 (KEM).

This file is complete: it is the contract. Do not add algorithm code here.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass

# --------------------------------------------------------------------------- errors


class CryptoError(Exception):
    """Base class for every error raised by sshare.crypto."""


class DecryptionError(CryptoError):
    """Authenticated decryption failed.

    The message must never say *why* (wrong key, bad tag, bad padding...):
    distinguishable errors become an oracle (T4: padding oracle).
    """


class UnknownSuiteError(CryptoError):
    """The requested suite name is not registered."""


class EnvelopeError(CryptoError):
    """An envelope is malformed or fails validation."""


# --------------------------------------------------------------------- primitives


class Hasher(ABC):
    """Collision-resistant hash function (T3)."""

    name: str
    digest_size: int  # bytes

    @abstractmethod
    def digest(self, data: bytes) -> bytes:
        """Return H(data), exactly ``digest_size`` bytes."""


class AEAD(ABC):
    """Authenticated encryption with associated data (T4).

    Security requirement for callers: a (key, nonce) pair is NEVER reused.
    """

    name: str
    key_size: int  # bytes
    nonce_size: int  # bytes
    tag_size: int  # bytes

    @abstractmethod
    def encrypt(
        self, key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b""
    ) -> bytes:
        """Return ciphertext || tag (len = len(plaintext) + tag_size)."""

    @abstractmethod
    def decrypt(
        self, key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b""
    ) -> bytes:
        """Return the plaintext, or raise DecryptionError (never partial output)."""


class KDF(ABC):
    """Key derivation function for high-entropy input, e.g. HKDF (T4)."""

    name: str

    @abstractmethod
    def derive(
        self, ikm: bytes, *, salt: bytes | None, info: bytes, length: int
    ) -> bytes:
        """Derive ``length`` bytes; distinct ``info`` => independent keys."""


class PasswordKDF(ABC):
    """Slow, salted KDF for low-entropy passwords, e.g. scrypt (T4)."""

    name: str

    @abstractmethod
    def derive(self, password: str, salt: bytes, length: int = 32) -> bytes:
        """Derive ``length`` bytes from ``password`` and ``salt``."""

    @abstractmethod
    def params(self) -> dict[str, int | str]:
        """Parameters to store next to the salt so the derivation can be repeated."""


@dataclass(frozen=True)
class KeyPair:
    """Raw-encoded key pair."""

    public: bytes
    private: bytes

    def __repr__(self) -> str:  # never print private keys by accident
        return f"KeyPair(public={self.public.hex()[:16]}..., private=<hidden>)"


class KEM(ABC):
    """Key encapsulation mechanism (T5/T6), with an authenticated variant.

    ``encap`` returns (shared_secret, enc): ``enc`` travels in the envelope
    (field ``epk``), ``shared_secret`` is fed to the KDF, never stored.
    The auth variant also binds the sender's static key (spec 3.4), so only
    the holder of ``sk_s`` could have produced ``enc``.
    """

    name: str
    public_key_size: int
    enc_size: int
    shared_secret_size: int

    @abstractmethod
    def generate_keypair(self) -> KeyPair: ...

    @abstractmethod
    def encap(self, pk_r: bytes) -> tuple[bytes, bytes]:
        """Return (shared_secret, enc) for recipient public key ``pk_r``."""

    @abstractmethod
    def decap(self, enc: bytes, sk_r: bytes) -> bytes:
        """Return the shared secret, or raise CryptoError on invalid input."""

    @abstractmethod
    def auth_encap(self, pk_r: bytes, sk_s: bytes) -> tuple[bytes, bytes]:
        """Like encap, but the shared secret also depends on DH(sk_s, pk_r)."""

    @abstractmethod
    def auth_decap(self, enc: bytes, sk_r: bytes, pk_s: bytes) -> bytes:
        """Like decap, for a sender with static public key ``pk_s``."""


class Signer(ABC):
    """Digital signature. NOT in spec v1 (the course has no signatures).

    Kept so Ed25519 (optional) or ML-DSA (phase B) can be plugged in later.
    """

    name: str

    @abstractmethod
    def generate_keypair(self) -> KeyPair: ...

    @abstractmethod
    def sign(self, sk: bytes, message: bytes) -> bytes: ...

    @abstractmethod
    def verify(self, pk: bytes, message: bytes, signature: bytes) -> bool: ...
