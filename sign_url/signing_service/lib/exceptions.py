class ConfigError(Exception):
      def __init__(self, message: str):
        super().__init__(message)


class CredentialError(Exception):
      def __init__(self, message: str):
        super().__init__(message)

class KeyNotFoundException(Exception):
      def __init__(self, message: str = "Key was not found. Run setup and try again."):
        super().__init__(message)

class CertNotFoundException(Exception):
      def __init__(self, message: str = "Certificate was not found. Run setup and try again."):
        super().__init__(message)