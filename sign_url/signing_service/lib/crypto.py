import os
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding

from .config import get_data_dir
from .constants import RSA_KEYS_PATH
from .exceptions import KeyNotFoundException
from .credentials import get_credentials


def get_key_path(key_file: str) -> Path:
    """
    Returns the full path to a key file in the application's data directory.

    :param key_file: Name of the key file
    :return: Path object pointing to the key file
    """
    return get_data_dir() / RSA_KEYS_PATH / key_file


def generate_keypair() -> rsa.RSAPrivateKey:
    """
    Generates an RSA keypair and saves the private and public keys to PEM files.
    
    :return: The generated RSA private key object
    """
    print("SIGNING-SERVICE: Generating private key...")
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    # Serialize private key
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )

    # Save private key
    client_id = get_credentials()["client_id"]
    private_key_filepath = get_key_path(f'{client_id}_private.pem')
    print(f"SIGNING-SERVICE: Saving private key to {private_key_filepath}")
    with open(private_key_filepath, "wb") as f:
        f.write(private_pem)

    # Serialize and save public key
    print("SIGNING-SERVICE: Generating public key...")
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    public_key_filepath = get_key_path(f'{client_id}_public.pem')
    print(f"SIGNING-SERVICE: Saving public key to {public_key_filepath}")
    with open(public_key_filepath, "wb") as f:
        f.write(public_pem)


def get_private_key() -> rsa.RSAPrivateKey:
    """
    Loads the RSA private key from disk.

    :return: RSA private key object
    :raises KeyNotFoundException: If the private key file does not exist or is empty
    """
    client_id = get_credentials()["client_id"]
    private_key_path = get_key_path(f'{client_id}_private.pem')
    if not private_key_path.exists() or private_key_path.stat().st_size == 0:
        raise KeyNotFoundException("SIGNING-SERVICE: Private key not found.")
    
    with open(private_key_path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def get_public_key() -> rsa.RSAPublicKey:
    """
    Loads the RSA public key from disk.

    :return: RSA public key object
    :raises KeyNotFoundException: If the public key file does not exist or is empty
    """
    client_id = get_credentials()["client_id"]
    public_key_path = get_key_path(f'{client_id}_public.pem')
    if not public_key_path.exists() or public_key_path.stat().st_size == 0:
        raise KeyNotFoundException("SIGNING-SERVICE: Public key not found.")
    
    with open(public_key_path, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def sign(message: bytes, private_key: rsa.RSAPrivateKey) -> bytes:
    """
    Signs a message using RSA-PSS with SHA-256.

    :param message: The message bytes to sign
    :param private_key: The RSA private key to use for signing
    :return: The signature bytes
    """
    return private_key.sign(
        message,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256()
    )

# Uncomment and use this function to verify signatures
# def verify(signature: bytes, message: bytes, public_key: rsa.RSAPublicKey) -> None:
#     """
#     Verifies a signature using RSA-PSS with SHA-256.
#
#     :param signature: Signature bytes
#     :param message: Original message bytes
#     :param public_key: RSA public key to verify the signature
#     :raises cryptography.exceptions.InvalidSignature: If verification fails
#     """
#     public_key.verify(
#         signature,
#         message,
#         padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
#         hashes.SHA256()
#     )