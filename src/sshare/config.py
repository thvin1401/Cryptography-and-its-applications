"""Load and validate config.yaml (spec 3.7).

D1 TODO: implement ``load_config``. Tests: tests/test_d1_config.py
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml  # noqa: F401  (you will need it)

# repo root / config.yaml  (src/sshare/config.py -> parents[2] is the repo root)
DEFAULT_CONFIG_PATH = Path(__file__).resolve().parents[2] / "config.yaml"

MIN_CHUNK_SIZE = 4 * 1024  # 4 KiB
MAX_CHUNK_SIZE = 16 * 1024 * 1024  # 16 MiB
MIN_SCRYPT_N = 2**14


class ConfigError(ValueError):
    """config.yaml is missing, unreadable, or invalid."""


@dataclass(frozen=True)
class PasswordKDFConfig:
    name: str
    n: int
    r: int
    p: int


@dataclass(frozen=True)
class Config:
    default_suite: str
    chunk_size: int
    password_kdf: PasswordKDFConfig
    escrow_public_key: str | None
    server_url: str
    home: Path  # already expanded: no "~"


def load_config(path: str | Path = DEFAULT_CONFIG_PATH) -> Config:
    """Read the YAML file at ``path`` and return a validated Config.

    Use ``yaml.safe_load`` (never ``yaml.load``: it can build arbitrary objects).

    Raise ConfigError (never KeyError/TypeError/OSError) when:
      - the file cannot be read or parsed;
      - a required key is missing (crypto.default_suite, crypto.chunk_size,
        crypto.password_kdf.{name,n,r,p}, client.server_url, client.home);
      - default_suite is not a non-empty string (do NOT check the registry
        here: suites are registered later);
      - chunk_size is not an int, not a power of 2, or outside
        [MIN_CHUNK_SIZE, MAX_CHUNK_SIZE];
      - password_kdf.name != "scrypt";
      - n is not a power of 2 or n < MIN_SCRYPT_N; r < 1; p < 1.
        (bool is a subclass of int in Python: ``True`` must not pass as 1.)

    ``escrow_public_key`` is optional (default None). ``home`` must go through
    ``Path(...).expanduser()``.
    """
    try:
        text = Path(path).read_text(encoding="utf-8")
        raw = yaml.safe_load(text)
    except (OSError, yaml.YAMLError) as e:
        raise ConfigError(f"Failed to read Config.yaml: {e}") from e

    try:
        default_suite = raw["crypto"]["default_suite"]

        if not isinstance(default_suite, str) or not default_suite.strip():
            raise ConfigError(f"default_suite: {default_suite} is invalid")

        chunk_size = raw["crypto"]["chunk_size"]

        if not isinstance(chunk_size, int) or isinstance(chunk_size, bool):
            raise ConfigError(f"chunk_size: {chunk_size} is not a valid int")
        if not (chunk_size > 0 and chunk_size & (chunk_size - 1) == 0):
            raise ConfigError(f"chunk_size: {chunk_size} is not a power of two")
        if not MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE:
            raise ConfigError(f"chunk_size: {chunk_size} is not in a valid range")

        name = raw["crypto"]["password_kdf"]["name"]

        if name != "scrypt":
            raise ConfigError(f"password_kdf.name: {name} is invalid")

        n = raw["crypto"]["password_kdf"]["n"]

        if not isinstance(n, int) or isinstance(n, bool):
            raise ConfigError(f"password_kdf.n: {n} is not a valid int")
        if not (n > 0 and n & (n - 1) == 0):
            raise ConfigError(f"password_kdf.n: {n} is not a power of two")
        if not n >= MIN_SCRYPT_N:
            raise ConfigError(f"password_kdf.n: {n} is shorter than min scrypt n")

        r = raw["crypto"]["password_kdf"]["r"]

        if not isinstance(r, int) or isinstance(r, bool):
            raise ConfigError(f"password_kdf.r: {r} is not a valid int")
        if not r >= 1:
            raise ConfigError(f"password_kdf.r: {r} is less than 1")

        p = raw["crypto"]["password_kdf"]["p"]

        if not isinstance(p, int) or isinstance(p, bool):
            raise ConfigError(f"password_kdf.p: {p} is not a valid int")
        if not p >= 1:
            raise ConfigError(f"password_kdf.p: {p} is less than 1")

        password_kdf = PasswordKDFConfig(name, n, r, p)
        escrow_public_key = raw["crypto"].get("escrow_public_key")
        server_url = raw["client"]["server_url"]
        home = raw["client"]["home"]

        return Config(
            default_suite,
            chunk_size,
            password_kdf,
            escrow_public_key,
            server_url,
            Path(home).expanduser(),
        )
    except (KeyError, TypeError) as e:
        raise ConfigError(f"missing or invalid key: {e}") from e
