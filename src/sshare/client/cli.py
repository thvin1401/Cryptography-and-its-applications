"""sshare command line. Commands are added step by step (spec section 4)."""

import typer

from sshare import __version__

app = typer.Typer(help="sshare: end-to-end encrypted file sharing")


@app.callback()
def main() -> None:
    """sshare: end-to-end encrypted file sharing."""


@app.command()
def version() -> None:
    """Print the sshare version."""
    typer.echo(__version__)


if __name__ == "__main__":
    app()
