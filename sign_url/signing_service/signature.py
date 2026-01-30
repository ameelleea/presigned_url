import hmac
import base64
import time
import sys
import binascii
import collections
import json
from hashlib import sha1, sha256
from io import UnsupportedOperation
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse, urlencode, quote
from typing import Optional

import six
import boto3
from botocore.client import Config
from dogpile.cache.api import NO_VALUE
from google.oauth2.service_account import Credentials

from .lib.crypto import sign
from .lib.constants import OPERATIONS, OPERATIONS_LITERAL, SUPPORTED_SIGN_URL_SERVICES, SUPPORTED_SIGN_URL_SERVICES_LITERAL
from .lib.crypto import get_private_key
from .lib.credentials import get_credentials

def sign_url(
    url: str,
    method: OPERATIONS_LITERAL,
    lifetime: int,
    service: SUPPORTED_SIGN_URL_SERVICES_LITERAL,
    rse_id: Optional[str] = None,
    signer_id: Optional[str] = None
) -> str:
    """
    Generates a signed URL for accessing a resource, supporting different signing services.

    Parameters:
        url (str): The URL to sign.
        method (OPERATIONS_LITERAL): The HTTP operation to perform, e.g., 'GET', 'PUT', or 'DELETE'.
        lifetime (int): Lifetime of the signed URL in seconds.
        service (SUPPORTED_SIGN_URL_SERVICES_LITERAL): Service used to sign the URL, one of 'gcs', 's3', 'swift', or 'custom'.
        rse_id (Optional[str]): ID of the RSE that the URL points to.
        signer_id (Optional[str]): Identifier of the credentials set to use for signing (for external services).

    Returns:
        str: The generated signed URL.
    """

    if service not in SUPPORTED_SIGN_URL_SERVICES:
        raise UnsupportedOperation('SIGNING-SERVICE: Service must be "gcs", "s3", "swift" or "custom"')

    if method not in OPERATIONS:
        raise UnsupportedOperation('SIGNING-SERVICE: Operation must be "read", "write", or "delete"')

    if not url:
        raise UnsupportedOperation('SIGNING-SERVICE: URL must not be empty')

    # Ensure lifetime is an integer
    if lifetime is not None and not isinstance(lifetime, int):
        try:
            lifetime = int(lifetime)
        except Exception:
            raise UnsupportedOperation('SIGNING-SERVICE: Lifetime must be convertible to numeric.')

    if service == 'gcs':
        print("SIGNING-SERVICE: Starting GCS signed URL generation")
        # Sample URL: https://storage.googleapis.com/example-bucket/cat.jpeg

        # Parse the URL to extract bucket and object names
        components = urlparse(url)
        bucket_name = components.path.split('/')[1]
        object_name = components.path.split('/')[2]

        # Encode the object name for the canonical URI
        escaped_object_name = quote(six.ensure_binary(object_name), safe=b"/~")
        canonical_uri = f"/{escaped_object_name}"
        print(f"SIGNING-SERVICE: Canonical URI: {canonical_uri}")

        # Get current timestamp for the request
        datetime_now = datetime.now(tz=timezone.utc)
        request_timestamp = datetime_now.strftime("%Y%m%dT%H%M%SZ")
        datestamp = datetime_now.strftime("%Y%m%d")
        print(f"SIGNING-SERVICE: Request timestamp: {request_timestamp}, Datestamp: {datestamp}")

        # Load service account credentials
        service_account_info = get_credentials('gcs', signer_id)
        google_credentials = Credentials.from_service_account_info(service_account_info)
        client_email = google_credentials.service_account_email
        credential_scope = f"{datestamp}/auto/storage/goog4_request"
        credential = f"{client_email}/{credential_scope}"
        print(f"SIGNING-SERVICE: Credential scope: {credential_scope}")

        # Create canonical headers
        headers = {"host": f"{bucket_name}.storage.googleapis.com"}
        canonical_headers = ""
        ordered_headers = collections.OrderedDict(sorted(headers.items()))
        for k, v in ordered_headers.items():
            canonical_headers += f"{k.lower()}:{str(v).lower()}\n"

        signed_headers = ";".join([k.lower() for k in ordered_headers.keys()])
        print(f"SIGNING-SERVICE: Signed headers: {signed_headers}")

        # Build query parameters
        query_parameters = {
            "X-Goog-Algorithm": "GOOG4-RSA-SHA256",
            "X-Goog-Credential": credential,
            "X-Goog-Date": request_timestamp,
            "X-Goog-Expires": lifetime,
            "X-Goog-SignedHeaders": signed_headers,
        }

        # Create canonical query string
        canonical_query_string = "&".join(
            f"{quote(str(k), safe='')}={quote(str(v), safe='')}" 
            for k, v in sorted(query_parameters.items())
        )
        print(f"SIGNING-SERVICE: Canonical query string: {canonical_query_string}")

        # Construct canonical request
        canonical_request = "\n".join([
            method,
            canonical_uri,
            canonical_query_string,
            canonical_headers,
            signed_headers,
            "UNSIGNED-PAYLOAD",
        ])
        canonical_request_hash = sha256(canonical_request.encode()).hexdigest()
        print(f"SIGNING-SERVICE: Canonical request hash: {canonical_request_hash}")

        # Construct string to sign
        string_to_sign = "\n".join([
            "GOOG4-RSA-SHA256",
            request_timestamp,
            credential_scope,
            canonical_request_hash,
        ])
        print("SIGNING-SERVICE: String to sign created")

        # Sign the string using the service account's private key
        signature = binascii.hexlify(
            google_credentials.signer.sign(string_to_sign)
        ).decode()
        print(f"SIGNING-SERVICE: Signature generated")

        # Build the final signed URL
        scheme_and_host = f"https://{headers['host']}"
        signed_url = f"{scheme_and_host}{canonical_uri}?{canonical_query_string}&x-goog-signature={signature}"

    elif service == 's3':
        print("SIGNING-SERVICE: Starting S3 signed URL generation")
        # Host-style URL example: https://bucket-name.s3.region-code.amazonaws.com/key-name
        # Example: https://prova-565.s3.eu-north-1.amazonaws.com/Dark-Souls-III-PS4-Wallpapers-36.jpg

        # Parse the URL to extract host and path components
        components = urlparse(url)
        host = components.netloc
        pathcomponents = components.path.split('/')
        hostcomponents = host.split('.')
        print(f"SIGNING-SERVICE: Parsed host: {host}, path components: {pathcomponents}")

        # Extract bucket, key, and region from the host-style URL
        bucket = hostcomponents[0]
        if len(pathcomponents) < 2:
            raise UnsupportedOperation("SIGNING-SERVICE: Not a valid Host-Style S3 URL")
        key = '/'.join(pathcomponents[1:])
        region = hostcomponents[2]
        print(f"SIGNING-SERVICE: Bucket: {bucket}, Key: {key}, Region: {region}")

        # Remove port number from host if present
        colon = host.find(':')
        port = '443'
        if colon >= 0:
            port = host[colon + 1:]
            host = host[:colon]
        print(f"SIGNING-SERVICE: Host: {host}, Port: {port}")

        # Load S3 credentials
        cred = get_credentials("s3", signer_id)
        access_key = cred.get('Access_key_ID')
        secret_key = cred.get('Secret_access_key')

        if access_key is None or secret_key is None:
            print("SIGNING-SERVICE: No access key is available, exiting.")
            sys.exit()

        # Determine S3 operation based on HTTP method
        if method == 'GET':
            s3op = 'get_object'
        elif method == 'PUT':
            s3op = 'put_object'
        else:
            s3op = 'delete_object'
        print(f"SIGNING-SERVICE: S3 operation: {s3op}")

        # Create S3 client with v4 signature
        s3 = boto3.client(
            service_name='s3',
            aws_access_key_id=access_key,
            aws_secret_access_key=secret_key,
            config=Config(
                signature_version='v4',
                region_name=region,
                s3={"addressing_style": "virtual"}
            )
        )
        print(f"SIGNING-SERVICE: S3 client initialized")

        # Generate presigned URL
        signed_url: str = s3.generate_presigned_url(
            s3op,
            Params={'Bucket': bucket, 'Key': key},
            ExpiresIn=lifetime
        )

    elif service == 'swift':
        # split URL to get hostname and path
        components = urlparse(url)
        host = components.netloc

        # remove port number from host if present
        colon = host.find(':')
        if colon >= 0:
            host = host[:colon]

        # use RSE ID to look up key
        cred_name = rse_id

        # look up tempurl signing key
        cred = REGION.get('swift-%s' % cred_name)
        if cred is NO_VALUE:
            rse_cred = get_rse_credentials()
            cred = rse_cred.get(cred_name)
            REGION.set('swift-%s' % cred_name, cred)
        tempurl_key = cred['tempurl_key']

        expires = int(time.time() + lifetime)  # type: ignore (lifetime could be None)

        # create signed URL
        with METRICS.timer('signswift'):
            hmac_body = '%s\n%s\n%s' % (method, expires, components.path)
            # Python 3 hmac only accepts bytes or bytearray
            sig = hmac.new(bytearray(tempurl_key, 'utf-8'), bytearray(hmac_body, 'utf-8'), sha1).hexdigest()
            signed_url = f'https://{host}{components.path}?temp_url_sig={sig}&temp_url_expires={expires}'

    elif service == 'custom':
        print(f"SIGNING-SERVICE: Signing {url} using custom service")

        # Load client credentials and private key
        print("SIGNING-SERVICE: Retrieving credentials and private key...")
        client_id = get_credentials("custom")["client_id"]
        PRIVATE_KEY = get_private_key()

        # Parse URL components
        print("SIGNING-SERVICE: Parsing URL")
        components = urlparse(url)
        host = components.netloc
        path = components.path
        print(f"SIGNING-SERVICE: Host={host}, Path={path}")

        # Calculate expiration timestamp
        print("SIGNING-SERVICE: Calculating expiry date")
        requested = datetime.now(timezone.utc)
        expires = (requested + timedelta(seconds=lifetime)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        print(f"SIGNING-SERVICE: Expires={expires}")

        # Build query parameters for the signed URL
        print("SIGNING-SERVICE: Building query parameters")
        query_parameters = {
            'X-Client-ID': client_id,
            'X-expires': expires,
            #'X-Algorithm': "RSA-PSS",
            'X-Algorithm': "NONE",
            'X-Hash': "SHA-256",
            'Method': method
        }

        # Construct canonical query string
        print("SIGNING-SERVICE: Building query string")
        query_string = ""
        ordered_query_parameters = collections.OrderedDict(sorted(query_parameters.items()))
        for k, v in ordered_query_parameters.items():
            encoded_k = quote(str(k), safe="")
            encoded_v = quote(str(v), safe="")
            query_string += f"{encoded_k}={encoded_v}&"
        query_string = query_string.rstrip("&")
        print(f"SIGNING-SERVICE: Query string: {query_string}")

        # Create payload to sign
        payload = path + query_string
        print(f"SIGNING-SERVICE: Payload to sign: {payload}")

        # Sign the payload
        print("SIGNING-SERVICE: Signing payload")
        signature = base64.urlsafe_b64encode(sign(bytearray(payload, 'utf-8'), PRIVATE_KEY)).rstrip(b'=').decode('utf-8')
        print(f"SIGNING-SERVICE: Signature generated: {signature}")

        # Assemble the final signed URL
        print("SIGNING-SERVICE: Assembling signed URL")
        signed_url = f"http://{host}{path}?{query_string}&X-signature={signature}"

        print("SIGNING-SERVICE: Signed URL generation completed successfully.")

    return signed_url
