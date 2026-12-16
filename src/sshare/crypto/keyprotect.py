"""Password -> keys, and protecting the user's secret key (spec 3.1, 3.2).

    master  = scrypt(password, salt_pw)
    auth_key = HKDF(master, info="sshare/v1/auth")   # sent to the server to log in
    kek_pw   = HKDF(master, info="sshare/v1/kek")    # NEVER leaves the client
    sk_blob  = AES-GCM(kek_pw, nonce, sk, AAD="sshare/v1/sk|" || username)

Every function takes the primitives as arguments (crypto-agility): this file
never names AES, HKDF or scrypt directly.

D2 TODO: implement the functions marked TODO. Tests: tests/test_d2_keyprotect.py
"""

from __future__ import annotations

import secrets  # noqa: F401  (you will need it)
from dataclasses import dataclass

from sshare.crypto.interfaces import AEAD, KDF, PasswordKDF

SALT_SIZE = 16  # bytes, spec 3.1
KEY_SIZE = 32  # bytes
INFO_AUTH = b"sshare/v1/auth"
INFO_KEK = b"sshare/v1/kek"
SK_AAD_PREFIX = b"sshare/v1/sk|"


@dataclass(frozen=True)
class PasswordKeys:
    """The two keys split from the password. (Given.)"""

    auth_key: bytes
    kek_pw: bytes

    def __repr__(self) -> str:  # never print keys by accident
        return "PasswordKeys(<hidden>)"


@dataclass(frozen=True)
class WrappedSecretKey:
    """sk encrypted under kek_pw. Safe to store locally and on the server. (Given.)"""

    nonce: bytes
    ct: bytes  # ciphertext || tag


def new_salt() -> bytes:
    """SALT_SIZE bytes from a CSPRNG."""
    raise NotImplementedError("TODO D2")


def derive_password_keys(
    password: str, salt: bytes, pkdf: PasswordKDF, kdf: KDF
) -> PasswordKeys:
    """master = pkdf.derive(password, salt, KEY_SIZE); then two HKDF calls with
    INFO_AUTH and INFO_KEK (salt=None, length=KEY_SIZE).

    Raise ValueError if len(salt) != SALT_SIZE.
    """
    raise NotImplementedError("TODO D2")


def sk_aad(username: str) -> bytes:
    """SK_AAD_PREFIX || username as UTF-8. Raise ValueError on an empty username."""
    raise NotImplementedError("TODO D2")


def wrap_secret_key(
    sk: bytes, kek_pw: bytes, username: str, aead: AEAD
) -> WrappedSecretKey:
    """Encrypt ``sk`` with a FRESH random nonce (aead.nonce_size bytes) and
    AAD = sk_aad(username)."""
    raise NotImplementedError("TODO D2")


def unwrap_secret_key(
    wrapped: WrappedSecretKey, kek_pw: bytes, username: str, aead: AEAD
) -> bytes:
    """Inverse of wrap_secret_key. Wrong password (=> wrong kek_pw), wrong
    username or a modified blob -> DecryptionError (raised by aead.decrypt)."""
    raise NotImplementedError("TODO D2")


__all__ = [
    "SALT_SIZE",
    "KEY_SIZE",
    "INFO_AUTH",
    "INFO_KEK",
    "SK_AAD_PREFIX",
    "PasswordKeys",
    "WrappedSecretKey",
    "new_salt",
    "derive_password_keys",
    "sk_aad",
    "wrap_secret_key",
    "unwrap_secret_key",
]
