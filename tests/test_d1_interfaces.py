"""D1: the interfaces are a contract (given, should pass immediately)."""

import pytest

from sshare.crypto import interfaces as I
from tests.fakes import FakeAEAD, FakeKDF, FakeKEM, Sha256Hasher


@pytest.mark.parametrize(
    "cls", [I.Hasher, I.AEAD, I.KDF, I.PasswordKDF, I.KEM, I.Signer]
)
def test_interfaces_are_abstract(cls):
    with pytest.raises(TypeError):
        cls()


def test_fakes_implement_interfaces():
    assert isinstance(Sha256Hasher(), I.Hasher)
    assert isinstance(FakeAEAD(), I.AEAD)
    assert isinstance(FakeKDF(), I.KDF)
    assert isinstance(FakeKEM(), I.KEM)


@pytest.mark.parametrize(
    "err", [I.DecryptionError, I.UnknownSuiteError, I.EnvelopeError]
)
def test_errors_share_a_base_class(err):
    assert issubclass(err, I.CryptoError)


def test_keypair_repr_hides_private_key():
    kp = I.KeyPair(public=b"\x01" * 32, private=b"\xaa" * 32)
    assert "aa" * 4 not in repr(kp)
