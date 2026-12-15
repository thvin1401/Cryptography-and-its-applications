"""Envelope format (spec 3.6) and header AAD (spec 3.3).

The envelope is the labelled "wrapper" stored next to the encrypted chunks:
version, suite, file_id, chunk header, encrypted metadata, sender kid and one
entry per recipient. It contains NO secret in the clear: everything sensitive
is already AEAD-encrypted before it gets here.

D1 TODO: implement the functions marked TODO. Tests: tests/test_d1_envelope.py
"""

from __future__ import annotations

import base64
import json
import secrets
import string
from dataclasses import dataclass

from sshare.crypto.interfaces import EnvelopeError, Hasher  # noqa: F401

ENVELOPE_VERSION = 1
FILE_ID_SIZE = 16  # bytes
PREFIX_SIZE = 7  # bytes, spec 3.3
MAX_CHUNKS = 2**32  # chunk index is 4 bytes in the nonce
_ENVELOPE_KEYS = frozenset(
    {"v", "suite", "file_id", "header", "meta", "sender", "recipients"}
)
_HEADER_KEYS = frozenset({"chunk_size", "prefix", "n_chunks"})
_RECIPIENT_KEYS = frozenset({"kid", "epk", "nonce", "wrapped"})
_META_KEYS = frozenset({"nonce", "ct"})
_SENDER_KEYS = frozenset({"kid"})


# ------------------------------------------------------------- data (given)


@dataclass(frozen=True)
class Header:
    chunk_size: int
    prefix: bytes  # PREFIX_SIZE random bytes
    n_chunks: int  # >= 1 (an empty file is one empty, `last` chunk)


@dataclass(frozen=True)
class Meta:
    nonce: bytes
    ct: bytes  # AEAD(K_meta, {filename, size, mime})


@dataclass(frozen=True)
class Recipient:
    kid: str
    epk: bytes  # KEM enc
    nonce: bytes
    wrapped: bytes  # AEAD(KEK, K_F)


@dataclass(frozen=True)
class Envelope:
    v: int
    suite: str
    file_id: bytes
    header: Header
    meta: Meta
    sender_kid: str
    recipients: tuple[Recipient, ...]


# ------------------------------------------------------------- base64url


def b64e(data: bytes) -> str:
    """URL-safe base64 WITHOUT '=' padding (alphabet A-Z a-z 0-9 - _)."""
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64d(text: str) -> bytes:
    """Strict inverse of b64e. Raise EnvelopeError on anything b64e can't produce.

    Reject: non-str, padding '=', '+', '/', whitespace/newlines, non-ASCII,
    and lengths with len % 4 == 1. Hint: check the alphabet yourself first,
    then re-add padding and call base64.urlsafe_b64decode.
    """

    if not isinstance(text, str):
        raise EnvelopeError(f"{text} is not a valid string")
    if len(text) % 4 == 1:
        raise EnvelopeError(f"{text} is not canonical base64url")

    valid_chars = string.ascii_letters + string.digits + "-_"

    for c in text:
        if c not in valid_chars:
            raise EnvelopeError(f"Letter {c}:{text.find(c)} is not valid")

    try:
        result = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))

        if b64e(result) != text:
            raise EnvelopeError(f"{text} is not canonical base64url")

        return result
    except ValueError as e:
        raise EnvelopeError(f"{text} is not canonical base64url") from e


# ------------------------------------------------------------- envelope


def new_file_id() -> bytes:
    """FILE_ID_SIZE bytes from a CSPRNG (which module? T1)."""
    return secrets.token_bytes(FILE_ID_SIZE)


def validate(env: Envelope) -> None:
    """Raise EnvelopeError unless:

    - v == ENVELOPE_VERSION (and is an int, not bool/str);
    - suite and sender_kid are non-empty str;
    - len(file_id) == FILE_ID_SIZE, len(header.prefix) == PREFIX_SIZE;
    - header.chunk_size is a positive int; 1 <= header.n_chunks <= MAX_CHUNKS;
    - recipients is non-empty, every kid is a non-empty str, kids are unique.
    """
    if not isinstance(env.v, int) or isinstance(env.v, bool):
        raise EnvelopeError(f"{env.v} is not a valid type of envelope version")
    if env.v != ENVELOPE_VERSION:
        raise EnvelopeError(f"{env.v} is not a valid envelope version")
    if not isinstance(env.suite, str):
        raise EnvelopeError(f"suite: {env.suite} is not a valid string")
    if not env.suite.strip():
        raise EnvelopeError("suite is empty or whitespace")
    if not isinstance(env.sender_kid, str):
        raise EnvelopeError("sender_kid is not a  valid string")
    if not env.sender_kid.strip():
        raise EnvelopeError("sender_kid is empty or whitespace")
    if len(env.file_id) != FILE_ID_SIZE:
        raise EnvelopeError(f"file_id size: {env.file_id} is invalid")
    if len(env.header.prefix) != PREFIX_SIZE:
        raise EnvelopeError(f"header.prefix size: {env.header.prefix} is invalid")
    if (
        not isinstance(env.header.chunk_size, int)
        or isinstance(env.header.chunk_size, bool)
        or env.header.chunk_size <= 0
    ):
        raise EnvelopeError("header.chunk_size is not a valid int")
    if not isinstance(env.header.n_chunks, int) or isinstance(
        env.header.n_chunks, bool
    ):
        raise EnvelopeError("header.n_chunks is not a valid int")
    if not 1 <= env.header.n_chunks <= MAX_CHUNKS:
        raise EnvelopeError("header.n_chunks is invalid")
    if env.recipients is None or len(env.recipients) == 0:
        raise EnvelopeError("recipients empty")

    kids = [r.kid for r in env.recipients]

    for k in kids:
        if not isinstance(k, str):
            raise EnvelopeError(f"Key id: {k} is not a valid string")
        if not k.strip():
            raise EnvelopeError("Key id is empty or whitespace")

    if len(kids) != len(set(kids)):
        raise EnvelopeError("A key id is used more than once")


def to_json(env: Envelope) -> str:
    """validate(env), then serialize with the spec 3.6 field names.

    bytes -> b64e. ``sender_kid`` is written as {"sender": {"kid": ...}}.
    Output must be deterministic: json.dumps(..., sort_keys=True,
    separators=(",", ":")).
    """

    validate(env)

    dict_json = {
        "v": env.v,
        "suite": env.suite,
        "file_id": b64e(env.file_id),
        "header": {
            "chunk_size": env.header.chunk_size,
            "prefix": b64e(env.header.prefix),
            "n_chunks": env.header.n_chunks,
        },
        "meta": {"nonce": b64e(env.meta.nonce), "ct": b64e(env.meta.ct)},
        "sender": {"kid": env.sender_kid},
        "recipients": [
            {
                "kid": r.kid,
                "epk": b64e(r.epk),
                "nonce": b64e(r.nonce),
                "wrapped": b64e(r.wrapped),
            }
            for r in env.recipients
        ],
    }

    return json.dumps(dict_json, sort_keys=True, separators=(",", ":"))


def from_json(text: str) -> Envelope:
    """Parse, convert b64 fields back to bytes, validate. Strict:

    every object must have EXACTLY the expected keys (missing or extra ->
    EnvelopeError); invalid JSON -> EnvelopeError; never let KeyError,
    TypeError or json.JSONDecodeError escape.
    """

    try:
        raw = json.loads(text)
    except json.JSONDecodeError as e:
        raise EnvelopeError("An error occurred when trying to decode Json ") from e

    data = _expect_keys(raw, _ENVELOPE_KEYS, "envelope")
    header_d = _expect_keys(data["header"], _HEADER_KEYS, "header")
    meta_d = _expect_keys(data["meta"], _META_KEYS, "meta")
    sender_d = _expect_keys(data["sender"], _SENDER_KEYS, "sender")

    if not isinstance(data["recipients"], list):
        raise EnvelopeError("recipients must be a list")

    recipients = []
    for i, r in enumerate(data["recipients"]):
        r_d = _expect_keys(r, _RECIPIENT_KEYS, f"recipients[{i}]")
        recipients.append(
            Recipient(
                kid=r_d["kid"],
                epk=b64d(r_d["epk"]),
                nonce=b64d(r_d["nonce"]),
                wrapped=b64d(r_d["wrapped"]),
            )
        )

    header = Header(
        header_d["chunk_size"], b64d(header_d["prefix"]), header_d["n_chunks"]
    )
    meta = Meta(b64d(meta_d["nonce"]), b64d(meta_d["ct"]))
    sender_kid = sender_d["kid"]

    env = Envelope(
        data["v"],
        data["suite"],
        b64d(data["file_id"]),
        header,
        meta,
        sender_kid,
        tuple(recipients),
    )

    validate(env)

    return env


def _expect_keys(obj: object, keys: frozenset[str], where: str) -> dict:
    """Return obj if it is a dict with EXACTLY ``keys``; else raise EnvelopeError.

    where: tên vị trí để thông báo lỗi dễ đọc, ví dụ "header", "recipients[1]".
    """
    if not isinstance(obj, dict):
        raise EnvelopeError(f"{where}: is not a valid dict")
    if set(obj) != keys:
        raise EnvelopeError(f"{where}: list key is invalid")

    return obj


# ------------------------------------------------------------- header AAD


def header_aad(env: Envelope, hasher: Hasher) -> bytes:
    """Digest of the immutable part of the envelope, used as AAD for every chunk.

    canonical = json.dumps(
        {"v", "suite", "file_id" (b64e), "chunk_size", "prefix" (b64e)},
        sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hasher.digest(canonical)

    Question to answer in your report: why are n_chunks, meta and recipients
    deliberately NOT included?
    """
    data = {
        "v": env.v,
        "suite": env.suite,
        "file_id": b64e(env.file_id),
        "chunk_size": env.header.chunk_size,
        "prefix": b64e(env.header.prefix),
    }

    canonical = json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hasher.digest(canonical)
