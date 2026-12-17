
"""PEM serialization utilities for RSA keys."""

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from .exceptions import KeySerializationError


def serialize_private_key(private_key, password: str | None = None) -> bytes:
    """Serialize an RSA private key to PEM bytes."""

    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise TypeError("private_key must be an RSA private key")

    try:
        if password is not None:
            if not isinstance(password, str):
                raise TypeError("password must be a string or None")

            if not password:
                raise ValueError("password cannot be empty")

            encryption = serialization.BestAvailableEncryption(
                password.encode("utf-8")
            )
        else:
            encryption = serialization.NoEncryption()

        return private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption,
        )

    except (TypeError, ValueError):
        raise
    except Exception as exc:
        raise KeySerializationError(
            "Failed to serialize private key"
        ) from exc


def serialize_public_key(public_key) -> bytes:
    """Serialize an RSA public key to PEM bytes."""

    if not isinstance(public_key, rsa.RSAPublicKey):
        raise TypeError("public_key must be an RSA public key")

    try:
        return public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    except Exception as exc:
        raise KeySerializationError(
            "Failed to serialize public key"
        ) from exc


def load_private_key(pem_data: bytes, password: str | None = None):
    """Load an RSA private key from PEM bytes."""

    if not isinstance(pem_data, bytes):
        raise TypeError("pem_data must be bytes")

    if password is not None and not isinstance(password, str):
        raise TypeError("password must be a string or None")

    try:
        key = serialization.load_pem_private_key(
            pem_data,
            password=password.encode("utf-8") if password else None,
        )

        if not isinstance(key, rsa.RSAPrivateKey):
            raise ValueError("PEM data does not contain an RSA private key")

        return key

    except (TypeError, ValueError):
        raise
    except Exception as exc:
        raise KeySerializationError(
            "Failed to load private key"
        ) from exc


def load_public_key(pem_data: bytes):
    """Load an RSA public key from PEM bytes."""

    if not isinstance(pem_data, bytes):
        raise TypeError("pem_data must be bytes")

    try:
        key = serialization.load_pem_public_key(pem_data)

        if not isinstance(key, rsa.RSAPublicKey):
            raise ValueError("PEM data does not contain an RSA public key")

        return key

    except (TypeError, ValueError):
        raise
    except Exception as exc:
        raise KeySerializationError(
            "Failed to load public key"
        ) from exc
