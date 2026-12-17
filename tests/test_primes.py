
import pytest

from my_rsa.primes import is_prime, generate_prime


@pytest.mark.parametrize("number", [2, 3, 5, 7, 11, 13, 97, 997])
def test_is_prime(number):
    assert is_prime(number) is True


@pytest.mark.parametrize("number", [0, 1, 4, 6, 8, 9, 15, 100])
def test_is_not_prime(number):
    assert is_prime(number) is False


def test_generate_prime():
    prime = generate_prime(16)

    assert prime.bit_length() == 16
    assert is_prime(prime)


@pytest.mark.parametrize("bits", [0, 1, -1])
def test_invalid_prime_size(bits):
    with pytest.raises(ValueError):
        generate_prime(bits)


def test_generate_2_bit_prime():
    prime = generate_prime(2)

    assert prime == 3
    assert is_prime(prime)


@pytest.mark.parametrize("bits", [True, "16", 16.0])
def test_invalid_prime_size_type(bits):
    with pytest.raises(TypeError):
        generate_prime(bits)
