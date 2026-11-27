import getpass
import sys

from security_vault import EnvVault, VaultError


def prompt_non_empty(label: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    value = input(f"{label}{suffix}: ").strip()
    return value or default


def main() -> int:
    vault = EnvVault(".env")
    print("MailVault — Secure .env Secret Setup")
    print("Secrets are hashed (PBKDF2-HMAC-SHA256) and encrypted (AES-256-GCM).")

    if vault.is_initialized():
        print("An initialized .env vault already exists.")
        passphrase = getpass.getpass("Current master passphrase: ")
        try:
            key = vault.unlock(passphrase)
        except VaultError as exc:
            print(f"Error: {exc}")
            return 1
        current = vault.load_smtp_config(key)
        host = prompt_non_empty("SMTP Host", current["host"] or "smtp.gmail.com")
        port_raw = prompt_non_empty("SMTP Port", str(current["port"] or 587))
        security_mode = prompt_non_empty("Security Mode (STARTTLS/SSL/PLAIN)", current["security_mode"] or "STARTTLS").upper()
        user = prompt_non_empty("SMTP Email", current["user"])
        sender_name = prompt_non_empty("Sender Display Name", current["sender_name"])
        app_password = getpass.getpass("SMTP App Password (leave blank to keep existing): ")
        dry_run_raw = prompt_non_empty("Dry-Run Mode (true/false)", "true" if current["dry_run"] else "false").lower()
        try:
            vault.save_smtp_config(
                key=key,
                host=host,
                port=int(port_raw),
                user=user,
                app_password=app_password if app_password else None,
                sender_name=sender_name,
                security_mode=security_mode,
                dry_run=dry_run_raw == "true",
            )
            print("Updated encrypted SMTP credentials in .env successfully.")
            return 0
        except (VaultError, ValueError) as exc:
            print(f"Error: {exc}")
            return 1

    passphrase = getpass.getpass("Create master passphrase (min 8 chars): ")
    confirm = getpass.getpass("Confirm master passphrase: ")
    if passphrase != confirm:
        print("Error: Passphrases do not match.")
        return 1

    configure_smtp = prompt_non_empty("Configure SMTP credentials now? (y/n)", "y").lower()
    smtp_config = None
    if configure_smtp == "y":
        host = prompt_non_empty("SMTP Host", "smtp.gmail.com")
        port = int(prompt_non_empty("SMTP Port", "587"))
        security_mode = prompt_non_empty("Security Mode (STARTTLS/SSL/PLAIN)", "STARTTLS").upper()
        user = prompt_non_empty("SMTP Email")
        sender_name = prompt_non_empty("Sender Display Name", "")
        app_password = getpass.getpass("SMTP App Password: ")
        dry_run = prompt_non_empty("Enable Dry-Run Mode (true/false)", "false").lower() == "true"
        smtp_config = {
            "host": host,
            "port": port,
            "security_mode": security_mode,
            "user": user,
            "sender_name": sender_name,
            "app_password": app_password,
            "dry_run": dry_run,
        }

    try:
        vault.initialize(passphrase, smtp_config=smtp_config)
        print("Initialized .env with hashed master passphrase and AES-256-GCM encrypted SMTP secrets.")
        return 0
    except (VaultError, ValueError) as exc:
        print(f"Error: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
