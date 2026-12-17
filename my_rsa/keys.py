
"""RSA key generation and key validation using cryptography."""

from cryptography.hazmat.primitives.asymmetric import rsa

from .exceptions import KeyGenerationError


def generate_rsa_keys(key_size: int = 3072):
    """
    Generate an RSA private key and corresponding public key.

    Args:
        key_size: RSA key size in bits. Minimum 2048.

    Returns:
        (private_key, public_key)
    """
    if not isinstance(key_size, int) or isinstance(key_size, bool):
        raise TypeError("key_size must be an integer")

    if key_size < 2048 or key_size % 256 != 0:
        raise ValueError(
            "key_size must be at least 2048 and a multiple of 256"
        )

    try:
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=key_size,
        )

        public_key = private_key.public_key()

        return private_key, public_key

    except Exception as exc:
        raise KeyGenerationError("RSA key generation failed") from exc
