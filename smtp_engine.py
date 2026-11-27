import mimetypes
import re
import smtplib
import ssl
import time
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid
from typing import Any


EMAIL_REGEX = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
MAX_ATTACHMENT_BYTES = 5 * 1024 * 1024
MAX_TOTAL_ATTACHMENTS_BYTES = 10 * 1024 * 1024


class SMTPEngineError(Exception):
    pass


def sanitize_header(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if "\r" in cleaned or "\n" in cleaned:
        raise SMTPEngineError(f"Invalid header characters detected in {field_name}")
    return cleaned


def validate_email_address(address: str) -> str:
    cleaned = sanitize_header(address, "email address")
    if len(cleaned) > 254 or not EMAIL_REGEX.match(cleaned):
        raise SMTPEngineError(f"Invalid email address: {cleaned}")
    return cleaned


def parse_address_list(raw_addresses: list[str] | str | None) -> list[str]:
    if not raw_addresses:
        return []
    if isinstance(raw_addresses, str):
        items = re.split(r"[,;\n]+", raw_addresses)
    else:
        items = raw_addresses
    validated: list[str] = []
    for item in items:
        stripped = item.strip()
        if stripped:
            validated.append(validate_email_address(stripped))
    return validated


def validate_smtp_config(config: dict[str, Any], allow_empty_in_dry_run: bool = False) -> None:
    if allow_empty_in_dry_run and config.get("dry_run"):
        return
    if not config.get("host"):
        raise SMTPEngineError("SMTP host is not configured")
    if not config.get("user"):
        raise SMTPEngineError("SMTP username/email is not configured")
    if not config.get("app_password"):
        raise SMTPEngineError("SMTP app password is not configured")
    validate_email_address(config["user"])
    port = int(config.get("port", 587))
    if not (1 <= port <= 65535):
        raise SMTPEngineError("SMTP port is out of range")


def open_smtp_client(config: dict[str, Any], timeout: int = 15) -> smtplib.SMTP:
    host = sanitize_header(str(config["host"]), "SMTP host")
    port = int(config["port"])
    mode = str(config.get("security_mode", "STARTTLS")).upper()
    ssl_context = ssl.create_default_context()

    if mode == "SSL":
        client: smtplib.SMTP = smtplib.SMTP_SSL(host, port, timeout=timeout, context=ssl_context)
        client.ehlo()
    else:
        client = smtplib.SMTP(host, port, timeout=timeout)
        client.ehlo()
        if mode == "STARTTLS":
            client.starttls(context=ssl_context)
            client.ehlo()

    client.login(config["user"], config["app_password"])
    return client


def test_smtp_connection(config: dict[str, Any]) -> dict[str, Any]:
    if config.get("dry_run"):
        return {
            "ok": True,
            "simulated": True,
            "latency_ms": 0,
            "detail": "Dry-run mode is active. Disable Dry-Run to test a live SMTP handshake.",
        }
    validate_smtp_config(config)
    start = time.perf_counter()
    try:
        with open_smtp_client(config, timeout=15) as client:
            code, resp = client.noop()
        elapsed_ms = int((time.perf_counter() - start) * 1000)
        return {
            "ok": True,
            "simulated": False,
            "latency_ms": elapsed_ms,
            "detail": f"Authenticated successfully via {config['security_mode']} (SMTP {code}: {resp.decode('utf-8', errors='ignore')})",
        }
    except smtplib.SMTPAuthenticationError as exc:
        raise SMTPEngineError("SMTP authentication failed. Verify your email and App Password.") from exc
    except (smtplib.SMTPException, OSError, ssl.SSLError) as exc:
        raise SMTPEngineError(f"SMTP connection error: {exc}") from exc


def build_email_message(
    sender_email: str,
    sender_name: str,
    to_addrs: list[str],
    subject: str,
    body: str,
    cc_addrs: list[str] | None = None,
    bcc_addrs: list[str] | None = None,
    attachments: list[dict[str, Any]] | None = None,
) -> EmailMessage:
    clean_subject = sanitize_header(subject, "subject")
    if not clean_subject:
        raise SMTPEngineError("Email subject cannot be empty")
    if not to_addrs:
        raise SMTPEngineError("At least one recipient is required")

    msg = EmailMessage()
    clean_sender = validate_email_address(sender_email)
    clean_sender_name = sanitize_header(sender_name, "sender name") if sender_name else ""
    msg["From"] = formataddr((clean_sender_name, clean_sender)) if clean_sender_name else clean_sender
    msg["To"] = ", ".join(to_addrs)
    if cc_addrs:
        msg["Cc"] = ", ".join(cc_addrs)
    msg["Subject"] = clean_subject
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=clean_sender.split("@", 1)[1])

    msg.set_content(body)

    total_size = 0
    for item in attachments or []:
        content: bytes = item["content"]
        filename = sanitize_header(item["filename"], "attachment filename")
        size = len(content)
        if size > MAX_ATTACHMENT_BYTES:
            raise SMTPEngineError(f"Attachment '{filename}' exceeds 5 MB limit")
        total_size += size
        if total_size > MAX_TOTAL_ATTACHMENTS_BYTES:
            raise SMTPEngineError("Total attachments size exceeds 10 MB limit")
        mime_type = item.get("mime_type") or mimetypes.guess_type(filename)[0] or "application/octet-stream"
        maintype, _, subtype = mime_type.partition("/")
        msg.add_attachment(content, maintype=maintype or "application", subtype=subtype or "octet-stream", filename=filename)

    return msg


def send_email(
    config: dict[str, Any],
    to_addrs: list[str],
    subject: str,
    body: str,
    cc_addrs: list[str] | None = None,
    bcc_addrs: list[str] | None = None,
    attachments: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    validate_smtp_config(config, allow_empty_in_dry_run=True)
    clean_to = parse_address_list(to_addrs)
    clean_cc = parse_address_list(cc_addrs)
    clean_bcc = parse_address_list(bcc_addrs)
    all_recipients = clean_to + clean_cc + clean_bcc
    if not all_recipients:
        raise SMTPEngineError("At least one valid recipient email is required")

    sender_email = config.get("user") or "dryrun@localhost.localdomain"
    sender_name = config.get("sender_name") or ""

    msg = build_email_message(
        sender_email=sender_email,
        sender_name=sender_name,
        to_addrs=clean_to,
        subject=subject,
        body=body,
        cc_addrs=clean_cc,
        bcc_addrs=clean_bcc,
        attachments=attachments,
    )

    if config.get("dry_run"):
        return {
            "status": "simulated",
            "message_id": str(msg["Message-ID"]),
            "recipients_count": len(all_recipients),
            "detail": f"Dry-run simulated delivery to {len(all_recipients)} recipient(s)",
        }

    try:
        with open_smtp_client(config, timeout=20) as client:
            client.send_message(msg, from_addr=sender_email, to_addrs=all_recipients)
        return {
            "status": "sent",
            "message_id": str(msg["Message-ID"]),
            "recipients_count": len(all_recipients),
            "detail": f"Delivered via {config['host']}:{config['port']} ({config['security_mode']})",
        }
    except smtplib.SMTPAuthenticationError as exc:
        raise SMTPEngineError("SMTP authentication failed. Check your App Password.") from exc
    except (smtplib.SMTPException, OSError, ssl.SSLError) as exc:
        raise SMTPEngineError(f"SMTP send failed: {exc}") from exc
