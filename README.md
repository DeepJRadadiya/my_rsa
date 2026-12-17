# MyRSA

**MyRSA** is a Python encryption toolkit that provides two approaches to RSA:

- **Educational RSA:** A simple textbook RSA implementation for learning how RSA key generation, encryption, and decryption work.
- **Practical encryption:** RSA-OAEP with SHA-256 and AES-256-GCM using hybrid encryption, powered by the `cryptography` library.

> **Security warning:** The educational RSA implementation uses textbook RSA without padding. It is not secure for real-world data. Use the hybrid encryption API for practical encryption. This project has not undergone an independent security audit.

## Features

- Educational RSA key generation and encryption.
- Prime number generation using the Miller-Rabin test.
- RSA-OAEP encryption and decryption with SHA-256.
- Hybrid encryption using RSA-OAEP and AES-256-GCM.
- PEM public and private key serialization.
- Optional password protection for private keys.
- Command-line interface for key generation and file encryption.
- Support for large files through hybrid encryption.
- 
**File size limitation:** The current implementation reads the
entire input file into memory before encryption or decryption.
Memory usage therefore increases with file size. Streaming
encryption is not currently supported.

## Requirements

- Python 3.10 or newer.
- `cryptography` 44.0.0 or newer.

## Installation

Install from PyPI:

```bash
pip install myrsa-encrypt
```

Or install the development version from GitHub:

```bash
git clone https://github.com/DeepJRadadiya/my_rsa.git
cd my_rsa
pip install -e .
```

## 1. Educational RSA

This API demonstrates the basic RSA process.

```python
from my_rsa import generate_keys, encrypt, decrypt

# Generate public and private keys.
public_key, private_key = generate_keys(bits=64)

message = "Hello from MyRSA!"

# Encrypt the message.
ciphertext = encrypt(message, public_key)

# Decrypt the message.
decrypted_message = decrypt(ciphertext, private_key)

print("Original:", message)
print("Encrypted:", ciphertext)
print("Decrypted:", decrypted_message)
```

The `bits` argument represents the size of each prime number, not the total RSA modulus size.

**Important:** This implementation encrypts each Unicode character separately. It is educational and should not be used to protect real data.

## 2. Practical Hybrid Encryption

For practical encryption, MyRSA combines:

- RSA-OAEP with SHA-256 to encrypt the AES key.
- AES-256-GCM to encrypt the actual message and detect tampering.

### Encrypt and decrypt a message

```python
from my_rsa.keys import generate_rsa_keys
from my_rsa.hybrid import encrypt_hybrid, decrypt_hybrid

# Generate RSA keys.
private_key, public_key = generate_rsa_keys(key_size=3072)

message = b"Hello from practical MyRSA encryption!"

# Encrypt.
encrypted_data = encrypt_hybrid(message, public_key)

# Decrypt.
decrypted_data = decrypt_hybrid(encrypted_data, private_key)

print("Original:", message.decode())
print("Decrypted:", decrypted_data.decode())
```

The encrypted result is a JSON-encoded package containing the encrypted AES key, nonce, and ciphertext.

Hybrid encryption supports large messages and files without trying to encrypt the entire message directly with RSA.

## 3. Key Management

MyRSA supports saving and loading RSA keys in PEM format.

```python
from my_rsa.keys import generate_rsa_keys
from my_rsa.serialization import (
    serialize_private_key,
    serialize_public_key,
    load_private_key,
    load_public_key,
)

private_key, public_key = generate_rsa_keys()

# Serialize keys.
private_pem = serialize_private_key(
    private_key,
    password="change-this-password"
)

public_pem = serialize_public_key(public_key)

# Load keys.
loaded_private_key = load_private_key(
    private_pem,
    password="change-this-password"
)

loaded_public_key = load_public_key(public_pem)

print("Keys saved and loaded successfully.")
```

Private keys can be protected with a password. Keep private keys confidential and never commit them to Git.

## 4. Command-Line Interface

MyRSA includes a command-line tool called `myrsa`.

Check the installed version:

```bash
myrsa version
```

### Generate RSA keys

```bash
myrsa keygen
```

By default, this generates a 3072-bit RSA key pair:

- `private.pem`
- `public.pem`

To password-protect the private key:

```bash
myrsa keygen --password
```

### Encrypt a file

```bash
myrsa encrypt --public public.pem --input message.txt --output encrypted.json
```

### Decrypt a file

```bash
myrsa decrypt --private private.pem --input encrypted.json --output decrypted.txt
```

For a password-protected private key:

```bash
myrsa decrypt --private private.pem --input encrypted.json --output decrypted.txt --password
```

The CLI does not overwrite existing output files. Choose a different output path if the file already exists.

## 5. Examples

The `examples/` directory contains runnable demonstrations:

| File | Description |
|---|---|
| `basic_encryption.py` | Educational RSA encryption and decryption. |
| `file_encryption.py` | Practical hybrid file encryption. |
| `key_management.py` | RSA key generation, PEM serialization, and loading. |

Run an example from the project root:

```bash
python examples/basic_encryption.py
```

## 6. Security Notes

- Educational textbook RSA is not suitable for real-world encryption.
- Use hybrid encryption for practical data protection.
- RSA-OAEP protects the AES key.
- AES-GCM provides encryption and integrity checking.
- Keep private keys secure and use password protection where appropriate.
- Do not share private keys or commit them to public repositories.
- Hybrid encryption does not authenticate the sender. Anyone with the recipient's public key can encrypt data for that recipient.
- This project has not been independently audited. Do not treat it as a replacement for a professionally reviewed security system.

## 7. Development and Testing

Clone the repository:

```bash
git clone https://github.com/DeepJRadadiya/my_rsa.git
cd my_rsa
```

Install development dependencies:

```bash
pip install -e .
pip install pytest
```

Run tests:

```bash
python -m pytest -v
```

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).

## Links

- GitHub: https://github.com/DeepJRadadiya/my_rsa
- Issues: https://github.com/DeepJRadadiya/my_rsa/issues
- PyPI: https://pypi.org/project/myrsa-encrypt/
