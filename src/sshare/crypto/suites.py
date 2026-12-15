"""Suite registry (spec 3.7).

A suite bundles one implementation of each interface under a stable name, e.g.
``X25519-HKDF-SHA256-AES256GCM``. New files use the suite named in config.yaml;
decryption uses the suite named in the envelope. Swapping algorithms (RSA-OAEP
in D9, ML-KEM in phase B) = registering a new suite; no other code changes.

D1 TODO: implement the methods marked TODO. Tests: tests/test_d1_suites.py
"""

from __future__ import annotations

from dataclasses import dataclass

from sshare.crypto.interfaces import AEAD, KDF, KEM, Hasher, UnknownSuiteError

# spec 3.3: nonce_i = prefix (7 B) || chunk index (4 B) || last flag (1 B)
STREAM_NONCE_SIZE = 12


@dataclass(frozen=True)
class Suite:
    """Immutable bundle of algorithms. (Given.)"""

    name: str
    kem: KEM
    kdf: KDF
    aead: AEAD
    hasher: Hasher


class SuiteRegistry:
    """Maps suite name -> Suite. Tests create a fresh instance each time."""

    def __init__(self) -> None:
        self._suites: dict[str, Suite] = {}

    def register(self, suite: Suite, *, replace: bool = False) -> None:
        """Add ``suite`` to the registry.

        Raise ValueError if:
          - the name is empty or only whitespace;
          - ``suite.aead.nonce_size`` != STREAM_NONCE_SIZE (our chunk nonce
            layout needs exactly 12 bytes);
          - the name is already registered and ``replace`` is False.
        """

        if not isinstance(suite.name, str):
            raise ValueError("Input suite.name is not a string")

        if not suite.name.strip():
            raise ValueError("Input suite.name is empty or only whitespace")

        if suite.aead.nonce_size != STREAM_NONCE_SIZE:
            raise ValueError("AEAD nonce must be 12 bytes")

        if suite.name in self and not replace:
            raise ValueError("Suite already registered")

        self._suites[suite.name] = suite

    def get(self, name: str) -> Suite:
        if name in self._suites:
            return self._suites[name]
        else:
            raise UnknownSuiteError(f"unknown suite: {name!r}")

    def names(self) -> list[str]:
        """Registered names, sorted."""
        return sorted(self._suites.keys())

    def __contains__(self, name: object) -> bool:
        return name in self._suites


# Process-wide registry used by the app. Real suites are registered in D2/D4.
REGISTRY = SuiteRegistry()


def register_suite(suite: Suite, *, replace: bool = False) -> None:
    REGISTRY.register(suite, replace=replace)


def get_suite(name: str) -> Suite:
    return REGISTRY.get(name)


def available_suites() -> list[str]:
    return REGISTRY.names()


__all__ = [
    "STREAM_NONCE_SIZE",
    "Suite",
    "SuiteRegistry",
    "REGISTRY",
    "register_suite",
    "get_suite",
    "available_suites",
    "UnknownSuiteError",
]
