"""D1 task 2: config loader (src/sshare/config.py)."""

from pathlib import Path

import pytest
import yaml

from sshare.config import DEFAULT_CONFIG_PATH, Config, ConfigError, load_config


def test_loads_repo_config_yaml():
    cfg = load_config(DEFAULT_CONFIG_PATH)
    assert isinstance(cfg, Config)
    assert cfg.default_suite == "X25519-HKDF-SHA256-AES256GCM"
    assert cfg.chunk_size == 65536
    assert (cfg.password_kdf.name, cfg.password_kdf.n) == ("scrypt", 2**15)
    assert cfg.escrow_public_key is None
    assert isinstance(cfg.home, Path) and "~" not in str(cfg.home)


def _write(tmp_path, mutate):
    raw = yaml.safe_load(DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))
    mutate(raw)
    p = tmp_path / "config.yaml"
    p.write_text(yaml.safe_dump(raw), encoding="utf-8")
    return p


def _set(section, key, value):
    def mutate(raw):
        raw[section][key] = value

    return mutate


def _set_kdf(key, value):
    def mutate(raw):
        raw["crypto"]["password_kdf"][key] = value

    return mutate


def _delete(section, key):
    def mutate(raw):
        del raw[section][key]

    return mutate


@pytest.mark.parametrize(
    "mutate",
    [
        _set("crypto", "chunk_size", 1000),  # not a power of 2
        _set("crypto", "chunk_size", 2048),  # too small (< 4 KiB)
        _set("crypto", "chunk_size", 2**25),  # too large (> 16 MiB)
        _set("crypto", "chunk_size", "65536"),  # wrong type
        _set("crypto", "default_suite", ""),
        _delete("crypto", "default_suite"),
        _set_kdf("n", 2**10),  # too weak (< 2^14)
        _set_kdf("n", 30000),  # not a power of 2
        _set_kdf("r", 0),
        _set_kdf("p", 0),
        _set_kdf("name", "md5"),
        _delete("client", "server_url"),
    ],
)
def test_invalid_config_rejected(tmp_path, mutate):
    with pytest.raises(ConfigError):
        load_config(_write(tmp_path, mutate))


def test_missing_file_raises_config_error(tmp_path):
    with pytest.raises(ConfigError):
        load_config(tmp_path / "missing.yaml")


def test_config_error_is_value_error():
    assert issubclass(ConfigError, ValueError)
