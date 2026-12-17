
import json

import pytest

from my_rsa.keys import generate_rsa_keys
from my_rsa.hybrid import encrypt_hybrid, decrypt_hybrid
from my_rsa.exceptions import DecryptionError


def test_hybrid_round_trip():
    private_key, public_key = generate_rsa_keys()

    message = b"Hello MyRSA"

    encrypted = encrypt_hybrid(message, public_key)
    decrypted = decrypt_hybrid(encrypted, private_key)

    assert decrypted == message


def test_large_message():
    private_key, public_key = generate_rsa_keys()

    message = b"A" * 1_000_000

    encrypted = encrypt_hybrid(message, public_key)
    decrypted = decrypt_hybrid(encrypted, private_key)

    assert decrypted == message


def test_empty_message():
    private_key, public_key = generate_rsa_keys()

    encrypted = encrypt_hybrid(b"", public_key)

    assert decrypt_hybrid(encrypted, private_key) == b""


def test_wrong_private_key():
    _, public_key = generate_rsa_keys()
    wrong_private_key, _ = generate_rsa_keys()

    encrypted = encrypt_hybrid(b"Secret", public_key)

    with pytest.raises(DecryptionError):
        decrypt_hybrid(encrypted, wrong_private_key)


def test_tampered_ciphertext():
    private_key, public_key = generate_rsa_keys()

    encrypted = encrypt_hybrid(b"Secret", public_key)
    package = json.loads(encrypted)

    package["ciphertext"] = package["ciphertext"][:-4] + "AAAA"

    tampered = json.dumps(package).encode("utf-8")

    with pytest.raises(DecryptionError):
        decrypt_hybrid(tampered, private_key)


def test_invalid_package():
    private_key, _ = generate_rsa_keys()

    with pytest.raises(DecryptionError):
        decrypt_hybrid(b"not a valid package", private_key)


def test_invalid_message_type():
    _, public_key = generate_rsa_keys()

    with pytest.raises(TypeError):
        encrypt_hybrid("Hello", public_key)
