
import pytest

from my_rsa.keys import generate_rsa_keys
from my_rsa.serialization import (
    serialize_private_key,
    serialize_public_key,
    load_private_key,
    load_public_key,
)


@pytest.fixture
def keys():
    return generate_rsa_keys(2048)


def test_private_key_round_trip(keys):
    private_key, _ = keys

    pem = serialize_private_key(private_key)
    loaded_key = load_private_key(pem)

    assert loaded_key.private_numbers() == private_key.private_numbers()


def test_public_key_round_trip(keys):
    _, public_key = keys

    pem = serialize_public_key(public_key)
    loaded_key = load_public_key(pem)

    assert loaded_key.public_numbers() == public_key.public_numbers()


def test_password_protected_private_key(keys):
    private_key, _ = keys
    password = "test-password"

    pem = serialize_private_key(private_key, password)

    loaded_key = load_private_key(pem, password)

    assert loaded_key.private_numbers() == private_key.private_numbers()


def test_wrong_password(keys):
    private_key, _ = keys

    pem = serialize_private_key(private_key, "correct-password")

    with pytest.raises(ValueError):
        load_private_key(pem, "wrong-password")


def test_empty_password_rejected(keys):
    private_key, _ = keys

    with pytest.raises(ValueError):
        serialize_private_key(private_key, "")


def test_invalid_private_key_data():
    with pytest.raises(ValueError):
        load_private_key(b"invalid pem data")


def test_invalid_public_key_data():
    with pytest.raises(ValueError):
        load_public_key(b"invalid pem data")


def test_invalid_private_key_type():
    with pytest.raises(TypeError):
        serialize_private_key("not a key")


def test_invalid_public_key_type():
    with pytest.raises(TypeError):
        serialize_public_key("not a key")
