"""D2 task 4: password -> keys, wrap/unwrap the secret key (spec 3.1, 3.2)."""

import pytest

from sshare.crypto.aead import AES256GCM
from sshare.crypto.interfaces import DecryptionError
from sshare.crypto.kdf import HkdfSha256, ScryptKDF
from sshare.crypto.keyprotect import (
    SALT_SIZE,
    PasswordKeys,
    WrappedSecretKey,
    derive_password_keys,
    new_salt,
    sk_aad,
    unwrap_secret_key,
    wrap_secret_key,
)

SALT = bytes(range(16))
SK = bytes(range(100, 132))  # stands in for an X25519 private key (32 bytes)
AEAD = AES256GCM()  # building it does nothing yet; only its methods are TODO


def keys(password="correct horse", salt=SALT):
    # n = 2^14 is the minimum allowed; enough for tests and faster than 2^15.
    # Built inside the function so an unfinished ScryptKDF fails one test at a
    # time instead of breaking the whole test run at import.
    return derive_password_keys(password, salt, ScryptKDF(n=2**14), HkdfSha256())


def test_new_salt():
    a, b = new_salt(), new_salt()
    assert len(a) == SALT_SIZE and a != b


def test_password_keys_are_split():
    k = keys()
    assert isinstance(k, PasswordKeys)
    assert len(k.auth_key) == len(k.kek_pw) == 32
    # the server learns auth_key; it must say nothing about kek_pw
    assert k.auth_key != k.kek_pw
    assert "hidden" in repr(k)


def test_password_keys_are_deterministic_and_salted():
    assert keys() == keys()
    assert keys(salt=bytes(16)) != keys()
    assert keys(password="Correct horse") != keys()


def test_salt_must_be_16_bytes():
    with pytest.raises(ValueError):
        keys(salt=b"short")


def test_sk_aad():
    assert sk_aad("alice") == b"sshare/v1/sk|alice"
    with pytest.raises(ValueError):
        sk_aad("")


def test_wrap_unwrap_roundtrip_with_fresh_nonce():
    kek = keys().kek_pw
    w1 = wrap_secret_key(SK, kek, "alice", AEAD)
    w2 = wrap_secret_key(SK, kek, "alice", AEAD)
    assert isinstance(w1, WrappedSecretKey)
    assert len(w1.nonce) == AEAD.nonce_size
    assert w1.nonce != w2.nonce and w1.ct != w2.ct  # never reuse a nonce
    assert SK not in w1.ct  # no plaintext leak
    assert unwrap_secret_key(w1, kek, "alice", AEAD) == SK


def test_wrong_password_fails():
    w = wrap_secret_key(SK, keys().kek_pw, "alice", AEAD)
    with pytest.raises(DecryptionError):
        unwrap_secret_key(w, keys(password="wrong").kek_pw, "alice", AEAD)


def test_wrong_username_fails():
    # AAD binds the blob to its owner: the server cannot hand Alice's blob to Bob
    kek = keys().kek_pw
    w = wrap_secret_key(SK, kek, "alice", AEAD)
    with pytest.raises(DecryptionError):
        unwrap_secret_key(w, kek, "bob", AEAD)


def test_tampered_blob_fails():
    kek = keys().kek_pw
    w = wrap_secret_key(SK, kek, "alice", AEAD)
    bad = WrappedSecretKey(nonce=w.nonce, ct=bytes([w.ct[0] ^ 1]) + w.ct[1:])
    with pytest.raises(DecryptionError):
        unwrap_secret_key(bad, kek, "alice", AEAD)
