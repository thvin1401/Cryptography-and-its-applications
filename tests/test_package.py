from fastapi.testclient import TestClient
from typer.testing import CliRunner

from sshare import __version__
from sshare.client.cli import app as cli_app
from sshare.server.main import app as server_app


def test_package_version():
    assert __version__ == "0.1.0"


def test_cli_version():
    result = CliRunner().invoke(cli_app, ["version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_server_health():
    response = TestClient(server_app).get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_crypto_backend_available():
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    assert X25519PrivateKey.generate().public_key() is not None
    assert len(AESGCM.generate_key(bit_length=256)) == 32
