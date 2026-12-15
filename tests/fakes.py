"""Test doubles for the crypto interfaces.

NOT cryptography: these only let D1 tests build Suite objects before the real
implementations exist (D2, D4). Never import them outside tests/.
"""

import hashlib

from sshare.crypto.interfaces import AEAD, KDF, KEM, Hasher, KeyPair


class Sha256Hasher(Hasher):
    name = "SHA-256"
    digest_size = 32

    def digest(self, data: bytes) -> bytes:
        return hashlib.sha256(data).digest()


class FakeAEAD(AEAD):
    name = "FAKE-AEAD"
    key_size = 32
    nonce_size = 12
    tag_size = 16

    def encrypt(self, key, nonce, plaintext, aad=b""):
        return plaintext + b"\x00" * self.tag_size

    def decrypt(self, key, nonce, ciphertext, aad=b""):
        return ciphertext[: -self.tag_size]


class FakeAEADNonce24(FakeAEAD):
    name = "FAKE-AEAD-24"
    nonce_size = 24


class FakeKDF(KDF):
    name = "FAKE-KDF"

    def derive(self, ikm, *, salt, info, length):
        return hashlib.sha256(ikm + info).digest()[:length]


class FakeKEM(KEM):
    name = "FAKE-KEM"
    public_key_size = 32
    enc_size = 32
    shared_secret_size = 32

    def generate_keypair(self):
        return KeyPair(public=b"p" * 32, private=b"s" * 32)

    def encap(self, pk_r):
        return b"k" * 32, b"e" * 32

    def decap(self, enc, sk_r):
        return b"k" * 32

    def auth_encap(self, pk_r, sk_s):
        return b"k" * 32, b"e" * 32

    def auth_decap(self, enc, sk_r, pk_s):
        return b"k" * 32
