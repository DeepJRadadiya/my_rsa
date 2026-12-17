
"""Command-line interface for MyRSA."""

import argparse
import getpass
import sys
from pathlib import Path

from . import __version__
from .keys import generate_rsa_keys
from .serialization import (
    serialize_private_key,
    serialize_public_key,
    load_private_key,
    load_public_key,
)
from .hybrid import encrypt_hybrid, decrypt_hybrid


def keygen(args):
    private_key, public_key = generate_rsa_keys(args.bits)

    private_path = Path(args.private)
    public_path = Path(args.public)

    if private_path.exists() or public_path.exists():
        raise FileExistsError(
            "Key file already exists. Choose different paths."
        )

    password = None

    if args.password:
        password = getpass.getpass("Enter private key password: ")
        confirmation = getpass.getpass("Confirm password: ")

        if password != confirmation:
            raise ValueError("Passwords do not match")

        if not password:
            raise ValueError("Password cannot be empty")

    private_data = serialize_private_key(private_key, password)
    public_data = serialize_public_key(public_key)

    try:
        with private_path.open("xb") as file:
            file.write(private_data)

        with public_path.open("xb") as file:
            file.write(public_data)

    except Exception:
        private_path.unlink(missing_ok=True)
        public_path.unlink(missing_ok=True)
        raise

    print("RSA keys generated successfully.")
    print(f"Private key: {private_path}")
    print(f"Public key: {public_path}")


def encrypt_file(args):
    public_key = load_public_key(Path(args.public).read_bytes())
    message = Path(args.input).read_bytes()

    encrypted = encrypt_hybrid(message, public_key)

    output_path = Path(args.output)

    if output_path.exists():
        raise FileExistsError(f"Output file already exists: {output_path}")

    with output_path.open("xb") as file:
        file.write(encrypted)

    print(f"Encrypted file saved to: {output_path}")


def decrypt_file(args):
    password = None

    if args.password:
        password = getpass.getpass("Private key password: ")

    private_key = load_private_key(
        Path(args.private).read_bytes(),
        password,
    )

    encrypted = Path(args.input).read_bytes()
    decrypted = decrypt_hybrid(encrypted, private_key)

    output_path = Path(args.output)

    if output_path.exists():
        raise FileExistsError(f"Output file already exists: {output_path}")

    with output_path.open("xb") as file:
        file.write(decrypted)

    print(f"Decrypted file saved to: {output_path}")


def main():
    parser = argparse.ArgumentParser(
        prog="myrsa",
        description="MyRSA encryption toolkit",
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True,
    )

    version_parser = subparsers.add_parser("version")
    version_parser.set_defaults(
        function=lambda args: print(f"MyRSA {__version__}")
    )

    keygen_parser = subparsers.add_parser("keygen")
    keygen_parser.add_argument("--bits", type=int, default=3072)
    keygen_parser.add_argument("--private", default="private.pem")
    keygen_parser.add_argument("--public", default="public.pem")
    keygen_parser.add_argument("--password", action="store_true")
    keygen_parser.set_defaults(function=keygen)

    encrypt_parser = subparsers.add_parser("encrypt")
    encrypt_parser.add_argument("--public", required=True)
    encrypt_parser.add_argument("--input", required=True)
    encrypt_parser.add_argument("--output", required=True)
    encrypt_parser.set_defaults(function=encrypt_file)

    decrypt_parser = subparsers.add_parser("decrypt")
    decrypt_parser.add_argument("--private", required=True)
    decrypt_parser.add_argument("--input", required=True)
    decrypt_parser.add_argument("--output", required=True)
    decrypt_parser.add_argument("--password", action="store_true")
    decrypt_parser.set_defaults(function=decrypt_file)

    args = parser.parse_args()

    try:
        args.function(args)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
