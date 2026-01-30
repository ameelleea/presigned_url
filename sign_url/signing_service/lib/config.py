import json
import shutil
import uuid
from pathlib import Path
import importlib.resources as pkg_resources
from platformdirs import user_config_dir, user_data_dir

from .constants import SS_CREDS_PATH
from .exceptions import ConfigError
from .utils import generate_client_secret

APP_NAME = "signing_service"


def get_config_dir() -> Path:
    """
    Returns the path to the user's configuration directory for the application.
    
    :return: Path object pointing to the config directory
    """
    return Path(user_config_dir(APP_NAME))


def get_data_dir() -> Path:
    """
    Returns the path to the user's data directory for the application.
    
    :return: Path object pointing to the data directory
    """
    return Path(user_data_dir(APP_NAME))


def initialize_app_resources():
    """
    Initializes application resources:
      - Creates configuration and data directories if they do not exist.
      - Copies default credential files from the package resources.
      - Generates a client ID and client secret and saves them to the credentials file.
    
    :raises ConfigError: If the credentials file path does not exist.
    """
    config_dir = get_config_dir()
    data_dir = get_data_dir()

    # Create directories if they don't exist
    config_dir.mkdir(parents=True, exist_ok=True)
    data_dir.mkdir(parents=True, exist_ok=True)

    # Paths to internal package resources
    creds_source_path = pkg_resources.files('signing_service').joinpath('resources/creds')
    creds_dest_path = data_dir / "creds"
    creds_dest_path.mkdir(exist_ok=True)

    # Copy default credentials if missing
    for filename in ["s3_clients.json", "gcs_clients.json"]:
        dest_file = creds_dest_path / filename
        if not dest_file.exists():
            print(f"SIGNING-SERVICE: Copying {filename} to {creds_dest_path}")
            shutil.copy(creds_source_path / filename, creds_dest_path)

    # Generate client ID and secret
    print("SIGNING-SERVICE: Generating client ID...")
    client_id = f"signer-{uuid.uuid4().hex}"

    print(f"SIGNING-SERVICE: Client ID generated: {client_id}")

    print("SIGNING-SERVICE: Generating client secret...")
    client_secret = generate_client_secret()

    # Prepare credentials data
    credentials_data = {"client_id": client_id, "client_secret": client_secret}

    # Save credentials to file
    filename = config_dir / SS_CREDS_PATH
    if not filename.exists():
        raise ConfigError(
            f"SIGNING-SERVICE: Path {filename} does not exist. Check that setup was run correctly."
        )

    with open(filename, "w", encoding="utf-8") as f:
        json.dump(credentials_data, f, indent=4)

    print(f"SIGNING-SERVICE: Credentials saved at {filename}")
