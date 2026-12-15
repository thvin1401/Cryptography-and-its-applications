"""D1 task 3: envelope format (src/sshare/crypto/envelope.py), spec 3.6."""

import dataclasses
import json

import pytest

from sshare.crypto.envelope import (
    FILE_ID_SIZE,
    PREFIX_SIZE,
    Envelope,
    Header,
    Meta,
    Recipient,
    b64d,
    b64e,
    from_json,
    header_aad,
    new_file_id,
    to_json,
)
from sshare.crypto.interfaces import EnvelopeError
from tests.fakes import Sha256Hasher

H = Sha256Hasher()


def sample(**overrides) -> Envelope:
    env = Envelope(
        v=1,
        suite="X25519-HKDF-SHA256-AES256GCM",
        file_id=bytes(range(16)),
        header=Header(chunk_size=65536, prefix=b"\x01" * 7, n_chunks=3),
        meta=Meta(nonce=b"\x02" * 12, ct=b"encrypted-meta+tag"),
        sender_kid="alice-20261207",
        recipients=(
            Recipient("alice-20261207", b"\x03" * 32, b"\x04" * 12, b"\x05" * 48),
            Recipient("bob-20261207", b"\x06" * 32, b"\x07" * 12, b"\x08" * 48),
        ),
    )
    return dataclasses.replace(env, **overrides)


# ------------------------------------------------------------------ base64url


@pytest.mark.parametrize("data", [b"", b"\x00", b"ab", b"abc", bytes(range(256))])
def test_b64_roundtrip_without_padding(data):
    text = b64e(data)
    assert "=" not in text and "+" not in text and "/" not in text
    assert b64d(text) == data


@pytest.mark.parametrize("bad", ["YQ==", "ab+c", "ab/c", "ab c", "A", "Zm9v\n", "é"])
def test_b64d_is_strict(bad):
    # Python's urlsafe_b64decode silently accepts many of these. Be strict:
    # two different strings must never decode to the same envelope.
    with pytest.raises(EnvelopeError):
        b64d(bad)


# ------------------------------------------------------------------ JSON


def test_json_roundtrip():
    env = sample()
    assert from_json(to_json(env)) == env


def test_json_uses_spec_field_names():
    d = json.loads(to_json(sample()))
    assert set(d) == {"v", "suite", "file_id", "header", "meta", "sender", "recipients"}
    assert d["sender"] == {"kid": "alice-20261207"}
    assert set(d["recipients"][0]) == {"kid", "epk", "nonce", "wrapped"}


def test_to_json_is_deterministic():
    assert to_json(sample()) == to_json(sample())


def _mutate_json(fn):
    d = json.loads(to_json(sample()))
    fn(d)
    return json.dumps(d)


@pytest.mark.parametrize(
    "fn",
    [
        lambda d: d.update(v=2),
        lambda d: d.update(v="1"),
        lambda d: d.pop("suite"),
        lambda d: d.update(extra="x"),  # unknown field
        lambda d: d["header"].update(prefix=b64e(b"\x01" * 6)),
        lambda d: d["header"].update(n_chunks=0),
        lambda d: d.update(file_id=b64e(b"\x00" * 15)),
        lambda d: d.update(recipients=[]),
        lambda d: d["recipients"].append(dict(d["recipients"][0])),  # dup kid
        lambda d: d["recipients"][0].update(epk="not base64!"),
    ],
)
def test_from_json_rejects_invalid(fn):
    with pytest.raises(EnvelopeError):
        from_json(_mutate_json(fn))


def test_from_json_rejects_garbage():
    with pytest.raises(EnvelopeError):
        from_json("{not json")


def test_to_json_validates_too():
    with pytest.raises(EnvelopeError):
        to_json(sample(recipients=()))


def test_new_file_id():
    a, b = new_file_id(), new_file_id()
    assert len(a) == FILE_ID_SIZE and a != b
    assert PREFIX_SIZE == 7


# ------------------------------------------------------------------ header AAD


def test_header_aad_is_a_digest():
    assert len(header_aad(sample(), H)) == H.digest_size


@pytest.mark.parametrize(
    "change",
    [
        {"suite": "OTHER-SUITE"},
        {"file_id": bytes(16)},
        {"header": Header(chunk_size=4096, prefix=b"\x01" * 7, n_chunks=3)},
        {"header": Header(chunk_size=65536, prefix=b"\x09" * 7, n_chunks=3)},
    ],
)
def test_header_aad_binds_header_fields(change):
    assert header_aad(sample(**change), H) != header_aad(sample(), H)


@pytest.mark.parametrize(
    "change",
    [
        {"header": Header(chunk_size=65536, prefix=b"\x01" * 7, n_chunks=99)},
        {"recipients": sample().recipients[:1]},
        {"meta": Meta(nonce=b"\x00" * 12, ct=b"x")},
    ],
)
def test_header_aad_ignores_mutable_fields(change):
    # recipients change on share/revoke without re-encrypting chunks;
    # truncation is caught by the `last` flag in the nonce, not by n_chunks.
    assert header_aad(sample(**change), H) == header_aad(sample(), H)


def test_header_aad_vector():
    # canonical = json.dumps({v, suite, file_id, chunk_size, prefix},
    #                        sort_keys=True, separators=(",", ":")) as UTF-8,
    # with file_id/prefix as unpadded base64url
    assert header_aad(sample(), H).hex() == (
        "750358f81a809a31e14baf3468fa8618f0ab7fa7767e063b4f44d085f891dad6"
    )
