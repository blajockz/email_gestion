import base64
import hashlib
import hmac
import os
import secrets
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from dotenv import dotenv_values


PBKDF2_ITERATIONS = 600_000
HASH_PREFIX = "pbkdf2_sha256"
CIPHER_PREFIX = "aes256gcm"
MIN_PASSPHRASE_LENGTH = 8

ENV_KEYS_ORDER = [
    "DASHBOARD_PASSWORD_HASH",
    "VAULT_KDF_SALT",
    "SMTP_HOST_ENC",
    "SMTP_PORT_ENC",
    "SMTP_USER_ENC",
    "SMTP_APP_PASSWORD_ENC",
    "SMTP_APP_PASSWORD_HASH",
    "SMTP_SENDER_NAME_ENC",
    "SMTP_SECURITY_MODE",
    "SMTP_DRY_RUN",
    "APP_HOST",
    "APP_PORT",
    "COOKIE_SECURE",
]


class VaultError(Exception):
    pass


def hash_secret(secret: str, iterations: int = PBKDF2_ITERATIONS) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt, iterations)
    return f"{HASH_PREFIX}${iterations}${salt.hex()}${digest.hex()}"


def verify_secret(secret: str, encoded_hash: str) -> bool:
    if not secret or not encoded_hash:
        return False
    parts = encoded_hash.split("$")
    if len(parts) != 4 or parts[0] != HASH_PREFIX:
        return False
    try:
        iterations = int(parts[1])
        salt = bytes.fromhex(parts[2])
        expected_digest = bytes.fromhex(parts[3])
    except ValueError:
        return False
    computed = hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(computed, expected_digest)


def derive_vault_key(passphrase: str, salt_hex: str) -> bytes:
    try:
        salt = bytes.fromhex(salt_hex)
    except ValueError as exc:
        raise VaultError("Invalid vault salt format") from exc
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, PBKDF2_ITERATIONS, dklen=32)


def encrypt_value(plaintext: str, key: bytes) -> str:
    if plaintext == "":
        return ""
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
    token = base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")
    return f"{CIPHER_PREFIX}${token}"


def decrypt_value(token: str, key: bytes) -> str:
    if not token:
        return ""
    parts = token.split("$", 1)
    if len(parts) != 2 or parts[0] != CIPHER_PREFIX:
        raise VaultError("Unsupported ciphertext format")
    try:
        raw = base64.urlsafe_b64decode(parts[1].encode("ascii"))
        nonce, ciphertext = raw[:12], raw[12:]
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
        return plaintext.decode("utf-8")
    except (ValueError, InvalidTag) as exc:
        raise VaultError("Failed to decrypt secret from vault") from exc


def mask_email(email: str) -> str:
    if not email or "@" not in email:
        return ""
    local, domain = email.split("@", 1)
    if len(local) <= 2:
        masked_local = local[0] + "*"
    else:
        masked_local = local[:2] + "*" * (len(local) - 2)
    return f"{masked_local}@{domain}"


class EnvVault:
    def __init__(self, env_path: Path | str = ".env") -> None:
        self.env_path = Path(env_path)

    def read_env(self) -> dict[str, str]:
        if not self.env_path.exists():
            return {}
        raw = dotenv_values(self.env_path)
        return {k: (v if v is not None else "") for k, v in raw.items()}

    def write_env(self, values: dict[str, str]) -> None:
        self.env_path.parent.mkdir(parents=True, exist_ok=True)
        ordered_keys = list(ENV_KEYS_ORDER)
        for key in values:
            if key not in ordered_keys:
                ordered_keys.append(key)
        lines: list[str] = []
        for key in ordered_keys:
            if key in values:
                sanitized = str(values[key]).replace("\r", "").replace("\n", "")
                lines.append(f"{key}={sanitized}")
        payload = "\n".join(lines) + "\n"
        tmp_path = self.env_path.with_suffix(".env.tmp")
        tmp_path.write_text(payload, encoding="utf-8")
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        os.replace(tmp_path, self.env_path)

    def is_initialized(self) -> bool:
        env = self.read_env()
        return bool(env.get("DASHBOARD_PASSWORD_HASH") and env.get("VAULT_KDF_SALT"))

    def initialize(self, passphrase: str, smtp_config: dict[str, Any] | None = None) -> bytes:
        if len(passphrase) < MIN_PASSPHRASE_LENGTH:
            raise VaultError(f"Master passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters")
        existing = self.read_env()
        salt_hex = secrets.token_bytes(16).hex()
        key = derive_vault_key(passphrase, salt_hex)
        updated: dict[str, str] = {
            "DASHBOARD_PASSWORD_HASH": hash_secret(passphrase),
            "VAULT_KDF_SALT": salt_hex,
            "SMTP_HOST_ENC": "",
            "SMTP_PORT_ENC": "",
            "SMTP_USER_ENC": "",
            "SMTP_APP_PASSWORD_ENC": "",
            "SMTP_APP_PASSWORD_HASH": "",
            "SMTP_SENDER_NAME_ENC": "",
            "SMTP_SECURITY_MODE": existing.get("SMTP_SECURITY_MODE") or "STARTTLS",
            "SMTP_DRY_RUN": existing.get("SMTP_DRY_RUN") or "false",
            "APP_HOST": existing.get("APP_HOST") or "127.0.0.1",
            "APP_PORT": existing.get("APP_PORT") or "5000",
            "COOKIE_SECURE": existing.get("COOKIE_SECURE") or "false",
        }
        self.write_env(updated)
        if smtp_config:
            self.save_smtp_config(
                key=key,
                host=str(smtp_config.get("host", "")).strip(),
                port=int(smtp_config.get("port", 587)),
                user=str(smtp_config.get("user", "")).strip(),
                app_password=str(smtp_config.get("app_password", "")),
                sender_name=str(smtp_config.get("sender_name", "")).strip(),
                security_mode=str(smtp_config.get("security_mode", "STARTTLS")).upper(),
                dry_run=bool(smtp_config.get("dry_run", False)),
            )
        return key

    def unlock(self, passphrase: str) -> bytes:
        env = self.read_env()
        stored_hash = env.get("DASHBOARD_PASSWORD_HASH", "")
        salt_hex = env.get("VAULT_KDF_SALT", "")
        if not stored_hash or not salt_hex:
            raise VaultError("Vault is not initialized")
        if not verify_secret(passphrase, stored_hash):
            raise VaultError("Invalid master passphrase")
        return derive_vault_key(passphrase, salt_hex)

    def save_smtp_config(
        self,
        key: bytes,
        host: str,
        port: int,
        user: str,
        app_password: str | None,
        sender_name: str,
        security_mode: str,
        dry_run: bool,
    ) -> None:
        if security_mode not in {"STARTTLS", "SSL", "PLAIN"}:
            raise VaultError("Security mode must be STARTTLS, SSL, or PLAIN")
        if not (1 <= port <= 65535):
            raise VaultError("SMTP port must be between 1 and 65535")
        env = self.read_env()
        env["SMTP_HOST_ENC"] = encrypt_value(host.strip(), key)
        env["SMTP_PORT_ENC"] = encrypt_value(str(port), key)
        env["SMTP_USER_ENC"] = encrypt_value(user.strip(), key)
        env["SMTP_SENDER_NAME_ENC"] = encrypt_value(sender_name.strip(), key)
        env["SMTP_SECURITY_MODE"] = security_mode
        env["SMTP_DRY_RUN"] = "true" if dry_run else "false"
        if app_password is not None and app_password != "":
            env["SMTP_APP_PASSWORD_ENC"] = encrypt_value(app_password, key)
            env["SMTP_APP_PASSWORD_HASH"] = hash_secret(app_password)
        self.write_env(env)

    def load_smtp_config(self, key: bytes) -> dict[str, Any]:
        env = self.read_env()
        host = decrypt_value(env.get("SMTP_HOST_ENC", ""), key)
        port_str = decrypt_value(env.get("SMTP_PORT_ENC", ""), key)
        user = decrypt_value(env.get("SMTP_USER_ENC", ""), key)
        app_password = decrypt_value(env.get("SMTP_APP_PASSWORD_ENC", ""), key)
        sender_name = decrypt_value(env.get("SMTP_SENDER_NAME_ENC", ""), key)
        security_mode = (env.get("SMTP_SECURITY_MODE") or "STARTTLS").upper()
        dry_run = (env.get("SMTP_DRY_RUN") or "false").lower() == "true"
        port = int(port_str) if port_str.isdigit() else 587
        return {
            "host": host,
            "port": port,
            "user": user,
            "app_password": app_password,
            "sender_name": sender_name,
            "security_mode": security_mode,
            "dry_run": dry_run,
        }

    def rotate_passphrase(self, current_passphrase: str, new_passphrase: str) -> bytes:
        if len(new_passphrase) < MIN_PASSPHRASE_LENGTH:
            raise VaultError(f"New passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters")
        old_key = self.unlock(current_passphrase)
        current_smtp = self.load_smtp_config(old_key)
        env = self.read_env()
        new_salt_hex = secrets.token_bytes(16).hex()
        new_key = derive_vault_key(new_passphrase, new_salt_hex)
        env["DASHBOARD_PASSWORD_HASH"] = hash_secret(new_passphrase)
        env["VAULT_KDF_SALT"] = new_salt_hex
        env["SMTP_HOST_ENC"] = encrypt_value(current_smtp["host"], new_key)
        env["SMTP_PORT_ENC"] = encrypt_value(str(current_smtp["port"]), new_key) if current_smtp["host"] else ""
        env["SMTP_USER_ENC"] = encrypt_value(current_smtp["user"], new_key)
        env["SMTP_SENDER_NAME_ENC"] = encrypt_value(current_smtp["sender_name"], new_key)
        if current_smtp["app_password"]:
            env["SMTP_APP_PASSWORD_ENC"] = encrypt_value(current_smtp["app_password"], new_key)
            env["SMTP_APP_PASSWORD_HASH"] = hash_secret(current_smtp["app_password"])
        self.write_env(env)
        return new_key

    def get_public_status(self, key: bytes | None = None) -> dict[str, Any]:
        env = self.read_env()
        initialized = self.is_initialized()
        app_pw_hash = env.get("SMTP_APP_PASSWORD_HASH", "")
        dash_hash = env.get("DASHBOARD_PASSWORD_HASH", "")
        status: dict[str, Any] = {
            "initialized": initialized,
            "smtp_configured": bool(
                env.get("SMTP_HOST_ENC")
                and env.get("SMTP_USER_ENC")
                and env.get("SMTP_APP_PASSWORD_ENC")
            ),
            "app_password_stored": bool(env.get("SMTP_APP_PASSWORD_ENC")),
            "security_mode": (env.get("SMTP_SECURITY_MODE") or "STARTTLS").upper(),
            "dry_run": (env.get("SMTP_DRY_RUN") or "false").lower() == "true",
            "password_hash_algorithm": "PBKDF2-HMAC-SHA256 (600,000 iterations)",
            "secret_encryption_cipher": "AES-256-GCM (derived in-memory key)",
            "dashboard_hash_preview": dash_hash[:36] + "..." if dash_hash else "",
            "app_password_hash_preview": app_pw_hash[:36] + "..." if app_pw_hash else "",
            "host": "",
            "port": 587,
            "user": "",
            "masked_user": "",
            "sender_name": "",
        }
        if key is not None and initialized:
            cfg = self.load_smtp_config(key)
            status["host"] = cfg["host"]
            status["port"] = cfg["port"]
            status["user"] = cfg["user"]
            status["masked_user"] = mask_email(cfg["user"])
            status["sender_name"] = cfg["sender_name"]
            status["security_mode"] = cfg["security_mode"]
            status["dry_run"] = cfg["dry_run"]
        return status
