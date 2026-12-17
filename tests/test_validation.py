
import pytest

from my_rsa import generate_keys, encrypt, decrypt


def test_generate_keys_rejects_small_bits():
    with pytest.raises(ValueError):
        generate_keys(bits=2)


def test_generate_keys_rejects_invalid_type():
    with pytest.raises(TypeError):
        generate_keys(bits="64")


def test_encrypt_rejects_non_string_message():
    public_key, _ = generate_keys(bits=64)

    with pytest.raises(TypeError):
        encrypt(123, public_key)


def test_encrypt_rejects_invalid_key():
    with pytest.raises(TypeError):
        encrypt("hello", [65537, 99991])


def test_decrypt_rejects_non_list_ciphertext():
    _, private_key = generate_keys(bits=64)

    with pytest.raises(TypeError):
        decrypt("invalid", private_key)


def test_decrypt_rejects_invalid_ciphertext_value():
    _, private_key = generate_keys(bits=64)

    with pytest.raises(TypeError):
        decrypt(["invalid"], private_key)


def test_decrypt_rejects_out_of_range_ciphertext():
    _, private_key = generate_keys(bits=64)

    with pytest.raises(ValueError):
        decrypt([private_key[1]], private_key)
