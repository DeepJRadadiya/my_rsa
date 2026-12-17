
"""Educational RSA implementation.

WARNING:
This module implements textbook RSA without padding.
It is intended for learning and experimentation only.
Do not use it to protect real-world data.
"""

from .primes import generate_prime


def gcd(a: int, b: int) -> int:
    """Calculate the greatest common divisor."""
    while b:
        a, b = b, a % b

    return abs(a)


def mod_inverse(e: int, phi: int) -> int:
    """
    Calculate the modular multiplicative inverse using
    the Extended Euclidean Algorithm.
    """
    if not isinstance(e, int) or isinstance(e, bool):
        raise TypeError("e must be an integer")

    if not isinstance(phi, int) or isinstance(phi, bool):
        raise TypeError("phi must be an integer")

    if phi <= 1:
        raise ValueError("phi must be greater than 1")

    old_r, r = e, phi
    old_s, s = 1, 0

    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s

    if old_r != 1:
        raise ValueError("Modular inverse does not exist")

    return old_s % phi


def _validate_key(key: tuple, name: str) -> tuple[int, int]:
    """Validate and return an RSA key tuple."""
    if not isinstance(key, tuple) or len(key) != 2:
        raise TypeError(f"{name} must be a tuple of (exponent, modulus)")

    exponent, modulus = key

    if (
        not isinstance(exponent, int)
        or isinstance(exponent, bool)
        or not isinstance(modulus, int)
        or isinstance(modulus, bool)
    ):
        raise TypeError("RSA key values must be integers")

    if exponent <= 0:
        raise ValueError("RSA exponent must be positive")

    if modulus <= 1:
        raise ValueError("RSA modulus must be greater than 1")

    return exponent, modulus


def generate_keys(bits: int = 16) -> tuple:
    """
    Generate educational RSA public and private keys.

    bits represents the size of each prime, not the
    total RSA modulus size.

    Returns:
        (public_key, private_key)
    """
    if not isinstance(bits, int) or isinstance(bits, bool):
        raise TypeError("bits must be an integer")

    if bits < 3:
        raise ValueError("bits must be at least 2")

    while True:
        p = generate_prime(bits)
        q = generate_prime(bits)

        if p != q:
            break

    n = p * q
    phi = (p - 1) * (q - 1)

    e = 65537

    # Find a valid public exponent.
    if gcd(e, phi) != 1:
        e = 3

        while gcd(e, phi) != 1:
            e += 2

    d = mod_inverse(e, phi)

    public_key = (e, n)
    private_key = (d, n)

    return public_key, private_key


def encrypt(message: str, public_key: tuple) -> list[int]:
    """
    Encrypt a string using educational textbook RSA.

    Each Unicode character is encrypted separately.
    """
    if not isinstance(message, str):
        raise TypeError("message must be a string")

    e, n = _validate_key(public_key, "public_key")

    message_values = [ord(char) for char in message]

    if any(value >= n for value in message_values):
        raise ValueError(
            "RSA modulus is too small for one or more characters. "
            "Generate larger keys."
        )

    return [pow(value, e, n) for value in message_values]


def decrypt(ciphertext: list[int], private_key: tuple) -> str:
    """
    Decrypt ciphertext using educational textbook RSA.
    """
    if not isinstance(ciphertext, list):
        raise TypeError("ciphertext must be a list of integers")

    d, n = _validate_key(private_key, "private_key")

    for value in ciphertext:
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
        ):
            raise TypeError("Ciphertext values must be integers")

        if value < 0 or value >= n:
            raise ValueError("Ciphertext contains an invalid value")

    message_values = [pow(value, d, n) for value in ciphertext]

    if any(value > 0x10FFFF for value in message_values):
        raise ValueError("Decryption produced invalid Unicode values")

    try:
        return "".join(chr(value) for value in message_values)
    except ValueError as exc:
        raise ValueError("Unable to decode decrypted message") from exc
