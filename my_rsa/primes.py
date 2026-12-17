
"""Prime number utilities for the educational RSA implementation."""

import secrets


def is_prime(n: int, k: int = 40) -> bool:
    """
    Check whether a number is probably prime using Miller-Rabin.

    Args:
        n: Number to check.
        k: Number of Miller-Rabin rounds.

    Returns:
        True if n is probably prime, otherwise False.
    """
    if not isinstance(n, int) or isinstance(n, bool):
        raise TypeError("n must be an integer")

    if not isinstance(k, int) or isinstance(k, bool):
        raise TypeError("k must be an integer")

    if k < 1:
        raise ValueError("k must be at least 1")

    if n < 2:
        return False

    small_primes = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)

    if n in small_primes:
        return True

    for prime in small_primes:
        if n % prime == 0:
            return False

    # Write n - 1 as d * 2^s
    d = n - 1
    s = 0

    while d % 2 == 0:
        d //= 2
        s += 1

    # Miller-Rabin rounds
    for _ in range(k):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)

        if x == 1 or x == n - 1:
            continue

        for _ in range(s - 1):
            x = pow(x, 2, n)

            if x == n - 1:
                break
        else:
            return False

    return True


def generate_prime(bits: int = 16) -> int:
    """
    Generate a probable prime with the requested bit length.

    Args:
        bits: Number of bits in the generated prime.

    Returns:
        A probable prime.
    """
    if not isinstance(bits, int) or isinstance(bits, bool):
        raise TypeError("bits must be an integer")

    if bits < 2:
        raise ValueError("bits must be at least 2")

    while True:
        candidate = secrets.randbits(bits)

        # Ensure exact bit length and odd number.
        candidate |= (1 << (bits - 1)) | 1

        if is_prime(candidate):
            return candidate
