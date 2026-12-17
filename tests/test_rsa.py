
import pytest

from my_rsa import (
    generate_keys,
    encrypt,
    decrypt,
    gcd,
    mod_inverse,
    is_prime,
    generate_prime,
)


def test_gcd():
    assert gcd(48, 18) == 6
    assert gcd(7, 3) == 1
    assert gcd(0, 5) == 5


def test_mod_inverse():
    assert mod_inverse(3, 11) == 4
    assert mod_inverse(7, 40) == 23


def test_mod_inverse_invalid():
    with pytest.raises(ValueError):
        mod_inverse(6, 12)


def test_prime_check():
    assert is_prime(2)
    assert is_prime(17)
    assert is_prime(101)

    assert not is_prime(1)
    assert not is_prime(15)
    assert not is_prime(100)


def test_generate_prime():
    prime = generate_prime(16)

    assert prime.bit_length() == 16
    assert is_prime(prime)


def test_generate_prime_invalid():
    with pytest.raises(ValueError):
        generate_prime(1)


def test_generate_keys():
    public_key, private_key = generate_keys(16)

    e, n = public_key
    d, private_n = private_key

    assert e > 0
    assert d > 0
    assert n == private_n
    assert n.bit_length() <= 32


def test_encrypt_decrypt():
    public_key, private_key = generate_keys(16)

    message = "Hello MyRSA"

    ciphertext = encrypt(message, public_key)
    decrypted = decrypt(ciphertext, private_key)

    assert decrypted == message


def test_empty_message():
    public_key, private_key = generate_keys(16)

    ciphertext = encrypt("", public_key)

    assert decrypt(ciphertext, private_key) == ""


def test_unicode_message():
    public_key, private_key = generate_keys(16)

    message = "Hello नमस्ते 🚀"

    ciphertext = encrypt(message, public_key)

    assert decrypt(ciphertext, private_key) == message


def test_invalid_message():
    public_key, _ = generate_keys(16)

    with pytest.raises(TypeError):
        encrypt(123, public_key)


def test_invalid_ciphertext():
    _, private_key = generate_keys(16)

    with pytest.raises(TypeError):
        decrypt("invalid", private_key)

    with pytest.raises(TypeError):
        decrypt([True], private_key)


def test_invalid_key():
    with pytest.raises(TypeError):
        encrypt("Hello", [3, 33])

    with pytest.raises(ValueError):
        encrypt("Hello", (0, 33))
