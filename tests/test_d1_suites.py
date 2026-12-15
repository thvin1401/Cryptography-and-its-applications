"""D1 task 1: suite registry (src/sshare/crypto/suites.py)."""

import pytest

from sshare.crypto.interfaces import UnknownSuiteError
from sshare.crypto.suites import Suite, SuiteRegistry
from tests.fakes import FakeAEAD, FakeAEADNonce24, FakeKDF, FakeKEM, Sha256Hasher


def make_suite(name="TEST-SUITE", aead=None):
    return Suite(
        name=name,
        kem=FakeKEM(),
        kdf=FakeKDF(),
        aead=aead or FakeAEAD(),
        hasher=Sha256Hasher(),
    )


@pytest.fixture
def registry():
    return SuiteRegistry()  # fresh registry per test: no global state leaks


def test_register_then_get_returns_same_suite(registry):
    s = make_suite()
    registry.register(s)
    assert registry.get("TEST-SUITE") is s
    assert "TEST-SUITE" in registry


def test_unknown_suite_raises_unknown_suite_error(registry):
    with pytest.raises(UnknownSuiteError):
        registry.get("NOPE")


def test_duplicate_name_rejected_unless_replace(registry):
    registry.register(make_suite())
    with pytest.raises(ValueError):
        registry.register(make_suite())
    replacement = make_suite()
    registry.register(replacement, replace=True)
    assert registry.get("TEST-SUITE") is replacement


@pytest.mark.parametrize("bad_name", ["", "   "])
def test_empty_name_rejected(registry, bad_name):
    with pytest.raises(ValueError):
        registry.register(make_suite(name=bad_name))


def test_aead_nonce_must_be_12_bytes(registry):
    # spec 3.3: nonce_i = prefix(7) || i(4) || last(1) = 12 bytes
    with pytest.raises(ValueError):
        registry.register(make_suite(aead=FakeAEADNonce24()))


def test_names_sorted(registry):
    for n in ["B", "A", "C"]:
        registry.register(make_suite(name=n))
    assert registry.names() == ["A", "B", "C"]


def test_suite_is_immutable():
    s = make_suite()
    with pytest.raises(AttributeError):
        s.name = "OTHER"
