
import sys
import os
import stat
import pytest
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


@pytest.mark.skipif(os.name != "posix", reason="Unix permissions only")
def test_private_key_permissions(monkeypatch, tmp_path):
    private_path = tmp_path / "private.pem"
    public_path = tmp_path / "public.pem"

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "myrsa",
            "keygen",
            "--private", str(private_path),
            "--public", str(public_path),
        ],
    )

    main()

    permissions = stat.S_IMODE(private_path.stat().st_mode)

    assert permissions == 0o600


def test_existing_public_key_is_not_deleted(monkeypatch, tmp_path):
    private_path = tmp_path / "private.pem"
    public_path = tmp_path / "public.pem"

    public_path.write_bytes(b"existing public file")

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "myrsa",
            "keygen",
            "--private", str(private_path),
            "--public", str(public_path),
        ],
    )

    with pytest.raises(SystemExit):
        main()

    assert not private_path.exists()
    assert public_path.read_bytes() == b"existing public file"
