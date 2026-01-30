import json
from pathlib import Path

import typer

from .lib.config import initialize_app_resources
from .lib.credentials import register_client
from .lib.crypto import generate_keypair
from .signature import sign_url

app = typer.Typer(help="Signing Service CLI: manage clients, keys, and presigned URLs.")


# -------- setup --------
@app.command()
def setup():
    """
    Initializes application resources and generates a new keypair.
    """
    initialize_app_resources()
    generate_keypair()
    typer.echo("SIGNING-SERVICE: Setup complete.")


# -------- register_client --------
@app.command()
def add_client(
    service: str = typer.Argument(..., help="Service being registered (e.g., 's3', 'gcs', 'custom')"),
    json_file: Path = typer.Argument(..., help="Path to credentials JSON file."),
    clientid: str = typer.Argument(..., help="The client ID under which to save the credentials")
):
    """
    Registers a new signing client for an external service.
    """
    if not json_file.exists():
        typer.echo(f"SIGNING-SERVICE: Error - file '{json_file}' does not exist.", err=True)
        raise typer.Exit(code=1)

    try:
        data = json.loads(json_file.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        typer.echo(f"SIGNING-SERVICE: Error - could not parse JSON: {e}", err=True)
        raise typer.Exit(code=1)

    register_client(service, clientid, data)
    typer.echo(f"SIGNING-SERVICE: Registered client '{clientid}' for service '{service}'.")


# -------- generate_keys --------
@app.command()
def rotate_keys(
    name: str = typer.Option("client", help="The client name for which to generate a new keypair")
):
    """
    Generates a new RSA keypair.
    """
    generate_keypair()
    typer.echo(f"SIGNING-SERVICE: Keypair generated.")


# -------- generate-url --------
@app.command()
def signurl(
    url: str = typer.Argument(..., help="The URL to sign"),
    method: str = typer.Argument(..., help="HTTP method: GET, PUT, DELETE"),
    lifetime: int = typer.Option(600, help="URL validity in seconds"),
    service: str = typer.Option("custom", help="Service used to sign the URL"),
    signer_id: str = typer.Option(None, help="Identifier of the credentials set to use for signing (for external services)")
):
    """
    Generates a signed URL for a given resource and method.
    """
    signed_url = sign_url(url, method.upper(), lifetime, service, None, signer_id)
    typer.echo(f"SIGNING-SERVICE: Signed URL: {signed_url}")


if __name__ == "__main__":
    app()
