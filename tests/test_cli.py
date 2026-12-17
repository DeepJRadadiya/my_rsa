
import sys

from my_rsa.cli import main


def test_cli_version(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["myrsa", "version"])

    main()

    assert "MyRSA 0.3.0" in capsys.readouterr().out


def test_cli_file_encryption(
    monkeypatch,
    tmp_path,
):
    private_path = tmp_path / "private.pem"
    public_path = tmp_path / "public.pem"
    input_path = tmp_path / "message.txt"
    encrypted_path = tmp_path / "encrypted.json"
    decrypted_path = tmp_path / "decrypted.txt"

    input_path.write_bytes(b"Testing MyRSA CLI")

    # Generate password-protected keys.
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "myrsa",
            "keygen",
            "--private", str(private_path),
            "--public", str(public_path),
            "--password",
        ],
    )

    passwords = iter(["test-password", "test-password"])

    monkeypatch.setattr(
        "my_rsa.cli.getpass.getpass",
        lambda _: next(passwords),
    )

    main()

    assert private_path.exists()
    assert public_path.exists()

    # Encrypt the message.
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "myrsa",
            "encrypt",
            "--public", str(public_path),
            "--input", str(input_path),
            "--output", str(encrypted_path),
        ],
    )

    main()

    assert encrypted_path.exists()

    # Decrypt the message.
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "myrsa",
            "decrypt",
            "--private", str(private_path),
            "--input", str(encrypted_path),
            "--output", str(decrypted_path),
            "--password",
        ],
    )

    monkeypatch.setattr(
        "my_rsa.cli.getpass.getpass",
        lambda _: "test-password",
    )

    main()

    assert decrypted_path.read_bytes() == input_path.read_bytes()
