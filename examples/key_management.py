
"""Demonstrate RSA key generation and PEM serialization."""

from getpass import getpass
from pathlib import Path
from tempfile import TemporaryDirectory

from my_rsa.keys import generate_rsa_keys
from my_rsa.serialization import (
    serialize_private_key,
    serialize_public_key,
    load_private_key,
    load_public_key,
)


def main():
    password = getpass("Enter a password for the private key: ")

    if not password:
        raise ValueError("Password cannot be empty")

    private_key, public_key = generate_rsa_keys(key_size=3072)

    with TemporaryDirectory() as temp_dir:
        folder = Path(temp_dir)

        private_path = folder / "private.pem"
        public_path = folder / "public.pem"

        # Save the keys.
        private_path.write_bytes(
            serialize_private_key(private_key, password=password)
        )
        public_path.write_bytes(
            serialize_public_key(public_key)
        )

        # Load the keys.
        loaded_private_key = load_private_key(
            private_path.read_bytes(),
            password=password,
        )
        loaded_public_key = load_public_key(
            public_path.read_bytes()
        )

        print("Private key saved and loaded successfully.")
        print("Public key saved and loaded successfully.")
        print("Private key type:", type(loaded_private_key).__name__)
        print("Public key type:", type(loaded_public_key).__name__)


if __name__ == "__main__":
    main()
