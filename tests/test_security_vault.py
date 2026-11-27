import secrets

import pytest

from security_vault import (
    EnvVault,
    VaultError,
    decrypt_value,
    derive_vault_key,
    encrypt_value,
    hash_secret,
    mask_email,
    verify_secret,
)


def test_hash_and_verify_secret() -> None:
    hashed = hash_secret("MySecretPassword123", iterations=10_000)
    assert hashed.startswith("pbkdf2_sha256$10000$")
    assert verify_secret("MySecretPassword123", hashed) is True
    assert verify_secret("WrongPassword", hashed) is False


def test_hash_secret_uses_unique_salts() -> None:
    first = hash_secret("SamePassword", iterations=10_000)
    second = hash_secret("SamePassword", iterations=10_000)
    assert first != second


@pytest.mark.parametrize(
    "bad_hash",
    [
        "",
        "invalid_format",
        "md5$1000$abcd$ef01",
        "pbkdf2_sha256$notanint$abcd$ef01",
        "pbkdf2_sha256$1000$nothex$nothex",
    ],
)
def test_verify_secret_rejects_malformed_hashes(bad_hash: str) -> None:
    assert verify_secret("anything", bad_hash) is False


def test_derive_vault_key_deterministic_and_validates_salt() -> None:
    salt = secrets.token_bytes(16).hex()
    key_a = derive_vault_key("Passphrase!2026", salt)
    key_b = derive_vault_key("Passphrase!2026", salt)
    assert len(key_a) == 32
    assert key_a == key_b

    with pytest.raises(VaultError):
        derive_vault_key("Passphrase!2026", "not-valid-hex")


def test_encrypt_and_decrypt_value_roundtrip() -> None:
    key = secrets.token_bytes(32)
    token_a = encrypt_value("smtp-app-password", key)
    token_b = encrypt_value("smtp-app-password", key)
    assert token_a.startswith("aes256gcm$")
    assert token_a != token_b
    assert decrypt_value(token_a, key) == "smtp-app-password"
    assert encrypt_value("", key) == ""
    assert decrypt_value("", key) == ""


def test_decrypt_value_rejects_wrong_key_tampering_and_prefix() -> None:
    key = secrets.token_bytes(32)
    other_key = secrets.token_bytes(32)
    token = encrypt_value("sensitive-data", key)

    with pytest.raises(VaultError):
        decrypt_value(token, other_key)

    tampered = token[:-2] + ("AA" if not token.endswith("AA") else "BB")
    with pytest.raises(VaultError):
        decrypt_value(tampered, key)

    with pytest.raises(VaultError):
        decrypt_value("plain$abc", key)


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("ayoub@example.com", "ay***@example.com"),
        ("ab@example.com", "a*@example.com"),
        ("invalid-email", ""),
        ("", ""),
    ],
)
def test_mask_email(raw: str, expected: str) -> None:
    assert mask_email(raw) == expected


def test_env_vault_initialize_unlock_and_no_plaintext(vault: EnvVault) -> None:
    assert vault.is_initialized() is False
    master = "MasterPass!2026"
    app_pw = "very-secret-app-pw"

    key = vault.initialize(
        master,
        smtp_config={
            "host": "smtp.gmail.com",
            "port": 587,
            "user": "user@gmail.com",
            "app_password": app_pw,
            "sender_name": "Sender",
            "security_mode": "STARTTLS",
            "dry_run": False,
        },
    )
    assert vault.is_initialized() is True
    assert len(key) == 32

    raw_env = vault.env_path.read_text(encoding="utf-8")
    assert master not in raw_env
    assert app_pw not in raw_env
    assert "smtp.gmail.com" not in raw_env
    assert "user@gmail.com" not in raw_env

    unlocked_key = vault.unlock(master)
    assert unlocked_key == key
    cfg = vault.load_smtp_config(unlocked_key)
    assert cfg["host"] == "smtp.gmail.com"
    assert cfg["port"] == 587
    assert cfg["user"] == "user@gmail.com"
    assert cfg["app_password"] == app_pw
    assert cfg["sender_name"] == "Sender"
    assert cfg["security_mode"] == "STARTTLS"
    assert cfg["dry_run"] is False


def test_env_vault_validation_and_password_preservation(vault: EnvVault) -> None:
    with pytest.raises(VaultError):
        vault.initialize("short")

    with pytest.raises(VaultError):
        vault.unlock("anything")

    key = vault.initialize("ValidPass!2026")

    with pytest.raises(VaultError):
        vault.unlock("WrongPass!2026")

    with pytest.raises(VaultError):
        vault.save_smtp_config(key, "smtp.gmail.com", 587, "a@b.com", "pw", "", "INVALID", False)

    with pytest.raises(VaultError):
        vault.save_smtp_config(key, "smtp.gmail.com", 99999, "a@b.com", "pw", "", "STARTTLS", False)

    vault.save_smtp_config(key, "smtp.gmail.com", 587, "a@b.com", "initial-pw", "Bot", "STARTTLS", False)
    vault.save_smtp_config(key, "smtp.gmail.com", 465, "a@b.com", None, "Updated Bot", "SSL", True)
    cfg = vault.load_smtp_config(key)
    assert cfg["app_password"] == "initial-pw"
    assert cfg["port"] == 465
    assert cfg["sender_name"] == "Updated Bot"
    assert cfg["security_mode"] == "SSL"
    assert cfg["dry_run"] is True


def test_env_vault_rotate_passphrase_and_public_status(vault: EnvVault) -> None:
    vault.initialize(
        "OldPass!2026",
        smtp_config={
            "host": "smtp.example.com",
            "port": 587,
            "user": "ayoub@example.com",
            "app_password": "keep-this-password",
            "sender_name": "Ayoub",
            "security_mode": "STARTTLS",
            "dry_run": True,
        },
    )
    new_key = vault.rotate_passphrase("OldPass!2026", "NewPass!2026")

    with pytest.raises(VaultError):
        vault.unlock("OldPass!2026")

    cfg = vault.load_smtp_config(new_key)
    assert cfg["app_password"] == "keep-this-password"
    assert cfg["host"] == "smtp.example.com"

    locked_status = vault.get_public_status(None)
    assert locked_status["initialized"] is True
    assert locked_status["smtp_configured"] is True
    assert locked_status["host"] == ""

    unlocked_status = vault.get_public_status(new_key)
    assert unlocked_status["host"] == "smtp.example.com"
    assert unlocked_status["masked_user"] == "ay***@example.com"
    assert "app_password" not in unlocked_status
