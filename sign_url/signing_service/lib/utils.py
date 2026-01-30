import base64
import secrets

class UnsupportedOperation(Exception):
    pass

def generate_client_secret(length=32):
    raw = secrets.token_bytes(length)
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")




    