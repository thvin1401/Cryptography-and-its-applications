"""FastAPI app. Endpoints are added on D6-D7 (spec section 5)."""

from fastapi import FastAPI

from sshare import __version__

app = FastAPI(title="sshare server", version=__version__)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": __version__}
