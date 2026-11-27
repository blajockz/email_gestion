import smtplib
from unittest.mock import MagicMock, patch

import pytest

from smtp_engine import (
    MAX_ATTACHMENT_BYTES,
    SMTPEngineError,
    build_email_message,
    parse_address_list,
    resolve_security_mode,
    sanitize_header,
    send_email,
    test_smtp_connection as check_smtp_connection,
    validate_email_address,
    validate_smtp_config,
)


def test_sanitize_header() -> None:
    assert sanitize_header("  Hello World  ", "subject") == "Hello World"
    with pytest.raises(SMTPEngineError):
        sanitize_header("Bad\r\nBcc: evil@example.com", "subject")
    with pytest.raises(SMTPEngineError):
        sanitize_header("Line1\nLine2", "subject")


def test_validate_email_address() -> None:
    assert validate_email_address("  user.name+tag@sub.example.com ") == "user.name+tag@sub.example.com"
    for invalid in ["", "not-an-email", "a@b", "bad\r\n@example.com", "a" * 250 + "@example.com"]:
        with pytest.raises(SMTPEngineError):
            validate_email_address(invalid)


def test_parse_address_list() -> None:
    parsed = parse_address_list("a@example.com, b@example.com; c@example.com\nd@example.com")
    assert parsed == ["a@example.com", "b@example.com", "c@example.com", "d@example.com"]
    assert parse_address_list(["x@example.com", " "]) == ["x@example.com"]
    assert parse_address_list(None) == []
    assert parse_address_list("") == []


def test_validate_smtp_config() -> None:
    validate_smtp_config({"dry_run": True}, allow_empty_in_dry_run=True)

    with pytest.raises(SMTPEngineError):
        validate_smtp_config({"host": "", "user": "a@b.com", "app_password": "pw", "port": 587})
    with pytest.raises(SMTPEngineError):
        validate_smtp_config({"host": "smtp.example.com", "user": "", "app_password": "pw", "port": 587})
    with pytest.raises(SMTPEngineError):
        validate_smtp_config({"host": "smtp.example.com", "user": "a@b.com", "app_password": "", "port": 587})
    with pytest.raises(SMTPEngineError):
        validate_smtp_config({"host": "smtp.example.com", "user": "a@b.com", "app_password": "pw", "port": 70000})


def test_build_email_message_plain_and_attachments() -> None:
    msg = build_email_message(
        sender_email="sender@example.com",
        sender_name="Sender Name",
        to_addrs=["dest@example.com"],
        cc_addrs=["cc@example.com"],
        subject="Plain Subject",
        body="Plain body text",
        attachments=[{"filename": "note.txt", "content": b"file content", "mime_type": "text/plain"}],
    )
    assert msg["Subject"] == "Plain Subject"
    assert "sender@example.com" in msg["From"]
    assert msg["To"] == "dest@example.com"
    assert msg["Cc"] == "cc@example.com"
    attachments = list(msg.iter_attachments())
    assert len(attachments) == 1
    assert attachments[0].get_filename() == "note.txt"


def test_build_email_message_validation_errors() -> None:
    with pytest.raises(SMTPEngineError):
        build_email_message("a@b.com", "", ["c@d.com"], "   ", "body")
    with pytest.raises(SMTPEngineError):
        build_email_message("a@b.com", "", [], "Subject", "body")
    with pytest.raises(SMTPEngineError):
        build_email_message(
            "a@b.com",
            "",
            ["c@d.com"],
            "Subject",
            "body",
            attachments=[{"filename": "big.bin", "content": b"x" * (MAX_ATTACHMENT_BYTES + 1)}],
        )


def test_smtp_connection_dry_run_and_live_mocks() -> None:
    dry_res = check_smtp_connection({"dry_run": True})
    assert dry_res["ok"] is True
    assert dry_res["simulated"] is True

    cfg = {
        "host": "smtp.example.com",
        "port": 587,
        "user": "sender@example.com",
        "app_password": "app-password",
        "security_mode": "STARTTLS",
        "dry_run": False,
    }
    mock_client = MagicMock()
    mock_client.__enter__.return_value = mock_client
    mock_client.noop.return_value = (250, b"OK")

    with patch("smtp_engine.smtplib.SMTP", return_value=mock_client) as smtp_cls:
        live_res = check_smtp_connection(cfg)
        assert live_res["ok"] is True
        assert live_res["simulated"] is False
        smtp_cls.assert_called_once_with("smtp.example.com", 587, timeout=15)
        mock_client.starttls.assert_called_once()
        mock_client.login.assert_called_once_with("sender@example.com", "app-password")


def test_smtp_connection_auth_failure() -> None:
    cfg = {
        "host": "smtp.example.com",
        "port": 465,
        "user": "sender@example.com",
        "app_password": "wrong",
        "security_mode": "SSL",
        "dry_run": False,
    }
    mock_client = MagicMock()
    mock_client.login.side_effect = smtplib.SMTPAuthenticationError(535, b"Auth failed")

    with patch("smtp_engine.smtplib.SMTP_SSL", return_value=mock_client):
        with pytest.raises(SMTPEngineError, match="authentication failed"):
            check_smtp_connection(cfg)


def test_resolve_security_mode_handles_port_mismatches() -> None:
    assert resolve_security_mode(465, "STARTTLS") == "SSL"
    assert resolve_security_mode(587, "SSL") == "STARTTLS"
    assert resolve_security_mode(465, "SSL") == "SSL"
    assert resolve_security_mode(587, "STARTTLS") == "STARTTLS"
    assert resolve_security_mode(25, "PLAIN") == "PLAIN"


def test_smtp_connection_disconnected_error() -> None:
    cfg = {
        "host": "smtp.example.com",
        "port": 465,
        "user": "sender@example.com",
        "app_password": "pw",
        "security_mode": "STARTTLS",
        "dry_run": False,
    }
    mock_ssl = MagicMock()
    mock_ssl.ehlo.side_effect = smtplib.SMTPServerDisconnected("Connection unexpectedly closed")
    mock_tls = MagicMock()
    mock_tls.ehlo.side_effect = smtplib.SMTPServerDisconnected("Connection unexpectedly closed")

    with patch("smtp_engine.smtplib.SMTP_SSL", return_value=mock_ssl) as ssl_cls, patch(
        "smtp_engine.smtplib.SMTP", return_value=mock_tls
    ) as tls_cls:
        with pytest.raises(SMTPEngineError, match="closed the connection unexpectedly"):
            check_smtp_connection(cfg)
        ssl_cls.assert_called_once()
        tls_cls.assert_called_once()


def test_smtp_starttls_falls_back_to_ssl_on_disconnect() -> None:
    cfg = {
        "host": "smtp.example.com",
        "port": 587,
        "user": "sender@example.com",
        "app_password": "pw",
        "security_mode": "STARTTLS",
        "dry_run": False,
    }
    mock_tls = MagicMock()
    mock_tls.starttls.side_effect = smtplib.SMTPServerDisconnected("Connection unexpectedly closed")
    mock_ssl = MagicMock()
    mock_ssl.__enter__.return_value = mock_ssl
    mock_ssl.noop.return_value = (250, b"OK")

    with patch("smtp_engine.smtplib.SMTP", return_value=mock_tls), patch(
        "smtp_engine.smtplib.SMTP_SSL", return_value=mock_ssl
    ) as ssl_cls:
        res = check_smtp_connection(cfg)
        assert res["ok"] is True
        assert "SSL on port 465" in res["detail"]
        ssl_cls.assert_called_once()


def test_send_email_dry_run_and_live() -> None:
    dry_res = send_email(
        config={"dry_run": True},
        to_addrs=["ayoub@example.com"],
        subject="Hello",
        body="Body",
    )
    assert dry_res["status"] == "simulated"
    assert dry_res["recipients_count"] == 1

    cfg = {
        "host": "smtp.example.com",
        "port": 587,
        "user": "sender@example.com",
        "app_password": "app-password",
        "sender_name": "Bot",
        "security_mode": "STARTTLS",
        "dry_run": False,
    }
    mock_client = MagicMock()
    mock_client.__enter__.return_value = mock_client

    with patch("smtp_engine.smtplib.SMTP", return_value=mock_client):
        live_res = send_email(
            config=cfg,
            to_addrs=["ayoub@example.com"],
            cc_addrs=["cc@example.com"],
            bcc_addrs=["bcc@example.com"],
            subject="Live Test",
            body="Message body",
        )
        assert live_res["status"] == "sent"
        assert live_res["recipients_count"] == 3
        mock_client.send_message.assert_called_once()
