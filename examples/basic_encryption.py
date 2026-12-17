
"""Demonstrate educational textbook RSA."""

from my_rsa import generate_keys, encrypt, decrypt


def main():
    # 64 bits per prime is sufficient for this ASCII demonstration.
    public_key, private_key = generate_keys(bits=64)

    message = "Hello from MyRSA!"

    encrypted = encrypt(message, public_key)
    decrypted = decrypt(encrypted, private_key)

    print("Original message:", message)
    print("Encrypted message:", encrypted)
    print("Decrypted message:", decrypted)


if __name__ == "__main__":
    main()
