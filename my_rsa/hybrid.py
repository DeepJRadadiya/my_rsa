
"""Hybrid encryption using RSA-OAEP and AES-256-GCM."""

import json
import base64
import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa

from .padding import encrypt_oaep, decrypt_oaep
from .exceptions import EncryptionError, DecryptionError

AAD = b"MyRSA|v1|RSA-OAEP-SHA256+A256GCM"

def encrypt_hybrid(
    message: bytes,
    public_key: rsa.RSAPublicKey,
) -> bytes:
    """
    Encrypt data using AES-256-GCM and wrap the AES key with RSA-OAEP.

    Returns a JSON-encoded package containing the encrypted AES key,
    nonce, and ciphertext.
    """

    if not isinstance(message, bytes):
        raise TypeError("message must be bytes")

    if not isinstance(public_key, rsa.RSAPublicKey):
        raise TypeError("public_key must be an RSA public key")

    try:
        aes_key = AESGCM.generate_key(bit_length=256)
        nonce = secrets.token_bytes(12)

        aesgcm = AESGCM(aes_key)
        ciphertext = aesgcm.encrypt(nonce, message, AAD)

        encrypted_key = encrypt_oaep(aes_key, public_key)

        package = {
            "version": 1,
            "algorithm": "RSA-OAEP-SHA256+A256GCM",
            "encrypted_key": base64.b64encode(encrypted_key).decode("ascii"),
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        }

        return json.dumps(package).encode("utf-8")

    except Exception as exc:
        if isinstance(exc, (TypeError, EncryptionError)):
            raise
        raise EncryptionError("Hybrid encryption failed") from exc


def decrypt_hybrid(
    encrypted_package: bytes,
    private_key: rsa.RSAPrivateKey,
) -> bytes:
    """Decrypt a package created by encrypt_hybrid()."""

    if not isinstance(encrypted_package, bytes):
        raise TypeError("encrypted_package must be bytes")

    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise TypeError("private_key must be an RSA private key")

    try:
        package = json.loads(encrypted_package.decode("utf-8"))

        if not isinstance(package, dict):
            raise ValueError("Invalid encrypted package")

        if package.get("version") != 1:
            raise ValueError("Unsupported package version")

        if package.get("algorithm") != "RSA-OAEP-SHA256+A256GCM":
            raise ValueError("Unsupported encryption algorithm")

        encrypted_key = base64.b64decode(
            package["encrypted_key"],
            validate=True,
        )
        nonce = base64.b64decode(package["nonce"], validate=True)
        ciphertext = base64.b64decode(
            package["ciphertext"],
            validate=True,
        )

        if len(nonce) != 12:
            raise ValueError("Invalid AES-GCM nonce")

        aes_key = decrypt_oaep(encrypted_key, private_key)

        if len(aes_key) != 32:
            raise ValueError("Invalid AES-256 key")

        aesgcm = AESGCM(aes_key)

        return aesgcm.decrypt(nonce, ciphertext, AAD)

    except Exception as exc:
        if isinstance(exc, (TypeError, DecryptionError)):
            raise
        raise DecryptionError(
            "Hybrid decryption failed: invalid package or authentication failure"
        ) from exc
