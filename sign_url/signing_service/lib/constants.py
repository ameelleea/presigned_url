from typing import Literal, get_args

"""
Constants.
"""
RSA_KEYS_PATH = "keys/"
SS_CREDS_PATH =  "creds/credentials.json"
S3_CREDS_PATH = "creds/s3_clients.json"
GCS_CREDS_PATH = "creds/gcs_clients.json"

OPERATIONS_LITERAL = Literal['GET', 'PUT', 'DELETE']
OPERATIONS = list(get_args(OPERATIONS_LITERAL))

SUPPORTED_SIGN_URL_SERVICES_LITERAL = Literal['gcs', 's3', 'swift', 'custom']
SUPPORTED_SIGN_URL_SERVICES = list(get_args(SUPPORTED_SIGN_URL_SERVICES_LITERAL))
