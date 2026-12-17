
"""RSA-OAEP encryption and decryption utilities."""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .exceptions import EncryptionError, DecryptionError


def encrypt_oaep(message: bytes, public_key: rsa.RSAPublicKey) -> bytes:
    """Encrypt bytes using RSA-OAEP with SHA-256."""

    if not isinstance(message, bytes):
        raise TypeError("message must be bytes")

    if not isinstance(public_key, rsa.RSAPublicKey):
        raise TypeError("public_key must be an RSA public key")

    try:
        return public_key.encrypt(
            message,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
    except ValueError as exc:
        raise EncryptionError(
            "Message is too large for RSA-OAEP. "
            "Use hybrid encryption for larger messages."
        ) from exc
    except Exception as exc:
        raise EncryptionError("RSA-OAEP encryption failed") from exc


def decrypt_oaep(ciphertext: bytes, private_key: rsa.RSAPrivateKey) -> bytes:
    """Decrypt bytes using RSA-OAEP with SHA-256."""

    if not isinstance(ciphertext, bytes):
        raise TypeError("ciphertext must be bytes")

    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise TypeError("private_key must be an RSA private key")

    try:
        return private_key.decrypt(
            ciphertext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
    except Exception as exc:
        raise DecryptionError("RSA-OAEP decryption failed") from exc
