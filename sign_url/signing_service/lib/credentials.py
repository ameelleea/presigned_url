import json
from io import UnsupportedOperation
from typing import Optional

from .config import get_config_dir, get_data_dir
from .constants import (
    SS_CREDS_PATH,
    GCS_CREDS_PATH,
    S3_CREDS_PATH,
    SUPPORTED_SIGN_URL_SERVICES,
    SUPPORTED_SIGN_URL_SERVICES_LITERAL,
)


def get_credentials(
    service: Optional[SUPPORTED_SIGN_URL_SERVICES_LITERAL] = "custom",
    key: Optional[str] = None
) -> dict:
    """
    Retrieve credentials for a specific service.

    :param service: Service name ("gcs", "s3", "swift", or "custom")
    :param key: Optional key for selecting a specific client
    :return: Dictionary containing the credentials
    :raises UnsupportedOperation: If the service or key is invalid
    :raises FileNotFoundError: If the credentials file does not exist or is empty
    """
    if service not in SUPPORTED_SIGN_URL_SERVICES:
        raise UnsupportedOperation(
            'Service must be one of "gcs", "s3", "swift", or "custom".'
        )

    if service == "custom":
        filepath = get_config_dir() / SS_CREDS_PATH
    elif service == "s3":
        filepath = get_data_dir() / S3_CREDS_PATH
    elif service == "gcs":
        filepath = get_data_dir() / GCS_CREDS_PATH
    elif service == "swift":
        print("SIGNING-SERVICE: This operation is not yet supported for this service.")
        return None

    if not filepath.exists() or filepath.stat().st_size == 0:
        raise FileNotFoundError(
            "SIGNING-SERVICE: Credentials not found. Run setup or manually register a client."
        )

    with open(filepath, "r", encoding="utf-8") as file:
        credentials = json.load(file)

    if service != "custom":
        if key in credentials:
            credentials = credentials[key]
        else:
            raise UnsupportedOperation(
                "SIGNING-SERVICE: Requested client is not registered."
            )

    return credentials


def register_client(
    service: SUPPORTED_SIGN_URL_SERVICES_LITERAL, key: str, data: dict
):
    """
    Register a new client for S3, GCS, or Swift.

    :param service: Service name that the credentials are for
    :param key: Name under which to save the credentials
    :param data: Dictionary of credentials to store
    :raises UnsupportedOperation: If the service is not supported
    """
    print("SIGNING-SERVICE: Saving client credentials to file...")

    if service not in SUPPORTED_SIGN_URL_SERVICES:
        raise UnsupportedOperation(
            'Service must be one of "gcs", "s3", "swift", or "custom".'
        )

    if service == "s3":
        filename = get_config_dir() / S3_CREDS_PATH
    elif service == "gcs":
        filename = get_config_dir() / GCS_CREDS_PATH
    elif service == "swift":
        print("SIGNING-SERVICE: This operation is not yet supported for this service.")
        return None

    # Load existing data if file exists, otherwise initialize empty dict
    if filename.exists():
        with open(filename, "r", encoding="utf-8") as f:
            existing_data = json.load(f)
    else:
        existing_data = {}

    # Add or update client credentials
    existing_data[key] = data

    # Save back to file
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(existing_data, f, indent=4, ensure_ascii=False)

    print(f"SIGNING-SERVICE: New {service} client registered under '{key}'.")