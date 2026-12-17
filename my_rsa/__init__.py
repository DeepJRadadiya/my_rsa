
"""MyRSA - Educational RSA encryption library."""

from .rsa import (
    generate_keys,
    encrypt,
    decrypt,
    gcd,
    mod_inverse,
)

from .primes import (
    is_prime,
    generate_prime,
)

__version__ = "0.3.0"

__all__ = [
    "generate_keys",
    "encrypt",
    "decrypt",
    "gcd",
    "mod_inverse",
    "is_prime",
    "generate_prime",
]
