"""Custom exceptions for MyRSA."""


class MyRSAError(Exception):
    """Base exception for MyRSA."""


class KeyGenerationError(MyRSAError):
    """Raised when RSA key generation fails."""


class EncryptionError(MyRSAError):
    """Raised when encryption fails."""


class DecryptionError(MyRSAError):
    """Raised when decryption fails."""


class KeySerializationError(MyRSAError):
    """Raised when key serialization or deserialization fails."""