"""D2 tasks 1-3: Sha256, AES256GCM, HkdfSha256, ScryptKDF.

Test vectors come from the standards, not from our own code:
- SHA-256 "abc": FIPS 180-2
- AES-256-GCM: NIST GCM spec (McGrew & Viega), test cases 13 and 14
- HKDF-SHA256: RFC 5869, test case 1
- scrypt: RFC 7914, section 12 (third vector)
"""

import pytest

from sshare.crypto.aead import AES256GCM
from sshare.crypto.hashing import Sha256
from sshare.crypto.interfaces import AEAD, KDF, DecryptionError, Hasher, PasswordKDF
from sshare.crypto.kdf import HkdfSha256, ScryptKDF

# ------------------------------------------------------------------ SHA-256


def test_sha256_vector():
    h = Sha256()
    assert isinstance(h, Hasher)
    assert h.digest(b"abc").hex() == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )
    assert len(h.digest(b"")) == h.digest_size == 32


# ------------------------------------------------------------------ AES-256-GCM

K0 = bytes(32)
N0 = bytes(12)


def test_gcm_nist_vectors():
    a = AES256GCM()
    assert isinstance(a, AEAD)
    # test case 13: empty plaintext -> only the tag
    assert a.encrypt(K0, N0, b"").hex() == "530f8afbc74536b9a963b4f1c4cb738b"
    # test case 14: 16 zero bytes
    assert a.encrypt(K0, N0, bytes(16)).hex() == (
        "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"
    )


def test_gcm_roundtrip_with_aad():
    a = AES256GCM()
    key, nonce = bytes(range(32)), bytes(range(12))
    ct = a.encrypt(key, nonce, b"hello", aad=b"header")
    assert len(ct) == len(b"hello") + a.tag_size
    assert a.decrypt(key, nonce, ct, aad=b"header") == b"hello"


@pytest.mark.parametrize(
    "change",
    ["key", "nonce", "aad", "flip_bit", "truncate"],
)
def test_gcm_rejects_any_change(change):
    a = AES256GCM()
    key, nonce, aad = bytes(range(32)), bytes(range(12)), b"header"
    ct = a.encrypt(key, nonce, b"secret data", aad=aad)
    if change == "key":
        key = bytes(32)
    elif change == "nonce":
        nonce = bytes(12)
    elif change == "aad":
        aad = b"HEADER"
    elif change == "flip_bit":
        ct = bytes([ct[0] ^ 1]) + ct[1:]
    elif change == "truncate":
        ct = ct[:-1]
    with pytest.raises(DecryptionError):
        a.decrypt(key, nonce, ct, aad=aad)


@pytest.mark.parametrize("bad", [{"key": bytes(16)}, {"nonce": bytes(16)}])
def test_gcm_rejects_wrong_sizes(bad):
    a = AES256GCM()
    args = {"key": K0, "nonce": N0, **bad}
    with pytest.raises(ValueError):
        a.encrypt(args["key"], args["nonce"], b"x")
    with pytest.raises(ValueError):
        a.decrypt(args["key"], args["nonce"], bytes(17))


# ------------------------------------------------------------------ HKDF


def test_hkdf_rfc5869_case1():
    k = HkdfSha256()
    assert isinstance(k, KDF)
    okm = k.derive(
        b"\x0b" * 22, salt=bytes(range(13)), info=bytes(range(0xF0, 0xFA)), length=42
    )
    assert okm.hex() == (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865"
    )


def test_hkdf_info_separates_keys():
    k = HkdfSha256()
    a = k.derive(b"m" * 32, salt=None, info=b"sshare/v1/auth", length=32)
    b = k.derive(b"m" * 32, salt=None, info=b"sshare/v1/kek", length=32)
    assert len(a) == len(b) == 32 and a != b


# ------------------------------------------------------------------ scrypt


def test_scrypt_rfc7914_vector():
    s = ScryptKDF(n=16384, r=8, p=1)
    assert isinstance(s, PasswordKDF)
    out = s.derive("pleaseletmein", b"SodiumChloride", length=64)
    assert out.hex() == (
        "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2"
        "d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887"
    )


def test_scrypt_params():
    assert ScryptKDF(n=2**15, r=8, p=1).params() == {
        "name": "scrypt",
        "n": 2**15,
        "r": 8,
        "p": 1,
    }


@pytest.mark.parametrize(
    "kwargs",
    [{"n": 2**10}, {"n": 30000}, {"r": 0}, {"p": 0}, {"n": True}, {"r": True}],
)
def test_scrypt_rejects_weak_params(kwargs):
    with pytest.raises(ValueError):
        ScryptKDF(**kwargs)
