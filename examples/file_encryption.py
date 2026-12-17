
"""Demonstrate practical hybrid file encryption."""

from pathlib import Path
from tempfile import TemporaryDirectory

from my_rsa.keys import generate_rsa_keys
from my_rsa.hybrid import encrypt_hybrid, decrypt_hybrid


def main():
    private_key, public_key = generate_rsa_keys(key_size=3072)

    original_content = (
        b"This file is encrypted using RSA-OAEP and AES-256-GCM."
    )

    with TemporaryDirectory() as temp_dir:
        folder = Path(temp_dir)

        input_file = folder / "message.txt"
        encrypted_file = folder / "encrypted.json"
        decrypted_file = folder / "decrypted.txt"

        input_file.write_bytes(original_content)

        # Encrypt the file contents.
        encrypted_data = encrypt_hybrid(
            input_file.read_bytes(),
            public_key,
        )
        encrypted_file.write_bytes(encrypted_data)

        # Decrypt the encrypted package.
        decrypted_data = decrypt_hybrid(
            encrypted_file.read_bytes(),
            private_key,
        )
        decrypted_file.write_bytes(decrypted_data)

        print("Original file:", input_file.read_text())
        print("Encrypted file created:", encrypted_file.exists())
        print("Decrypted file:", decrypted_file.read_text())


if __name__ == "__main__":
    main()
