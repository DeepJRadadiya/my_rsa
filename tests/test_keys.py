
import pytest

from my_rsa.keys import generate_rsa_keys
from cryptography.hazmat.primitives.asymmetric import rsa


def test_generate_rsa_keys():
    private_key, public_key = generate_rsa_keys(2048)

    assert isinstance(private_key, rsa.RSAPrivateKey)
    assert isinstance(public_key, rsa.RSAPublicKey)
    assert private_key.key_size == 2048


def test_generate_rsa_keys_default_size():
    private_key, public_key = generate_rsa_keys()

    assert private_key.key_size == 3072
    assert public_key.key_size == 3072


@pytest.mark.parametrize("key_size", [1024, 1536, 2049])
def test_invalid_key_size(key_size):
    with pytest.raises(ValueError):
        generate_rsa_keys(key_size)

def test_generate_rsa_keys_with_2560_bits():
    private_key, public_key = generate_rsa_keys(2560)

    assert private_key.key_size == 2560
    assert public_key.key_size == 2560

@pytest.mark.parametrize("key_size", [True, "2048", 2048.0])
def test_invalid_key_size_type(key_size):
    with pytest.raises(TypeError):
        generate_rsa_keys(key_size)
