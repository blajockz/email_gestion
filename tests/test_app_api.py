import io
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from app import InMemorySessionStore, LoginRateLimiter


def test_login_rate_limiter() -> None:
    limiter = LoginRateLimiter(max_attempts=3, window_seconds=60)
    assert limiter.is_blocked("127.0.0.1") is False
    limiter.record_failure("127.0.0.1")
    limiter.record_failure("127.0.0.1")
    assert limiter.is_blocked("127.0.0.1") is False
    limiter.record_failure("127.0.0.1")
    assert limiter.is_blocked("127.0.0.1") is True
    limiter.reset("127.0.0.1")
    assert limiter.is_blocked("127.0.0.1") is False


def test_in_memory_session_store() -> None:
    store = InMemorySessionStore(ttl_seconds=60)
    sid, csrf = store.create(b"key-one")
    entry = store.get(sid)
    assert entry is not None
    assert entry["vault_key"] == b"key-one"
    assert entry["csrf_token"] == csrf

    store.update_key(sid, b"key-two")
    assert store.get_any_active_key() == b"key-two"

    store.destroy(sid)
    assert store.get(sid) is None
    assert store.get_any_active_key() is None


def test_security_headers_and_static_routes(client: Any) -> None:
    resp = client.get("/")
    assert resp.status_code == 200
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["Referrer-Policy"] == "no-referrer"
    assert "default-src 'self'" in resp.headers["Content-Security-Policy"]

    api_resp = client.get("/api/auth/status")
    assert api_resp.status_code == 200
    assert "no-store" in api_resp.headers["Cache-Control"]
    assert client.get("/static/css/style.css").status_code == 200
    assert client.get("/static/js/app.js").status_code == 200


def test_auth_setup_login_logout_rotate_and_rate_limit(client: Any) -> None:
    status = client.get("/api/auth/status").get_json()
    assert status["initialized"] is False
    assert status["authenticated"] is False

    mismatch = client.post(
        "/api/auth/setup",
        json={"passphrase": "Password!123", "confirm_passphrase": "Different!123"},
    )
    assert mismatch.status_code == 400

    setup = client.post(
        "/api/auth/setup",
        json={"passphrase": "Password!123", "confirm_passphrase": "Password!123"},
    )
    assert setup.status_code == 201
    csrf = setup.get_json()["csrf_token"]
    headers = {"X-CSRF-Token": csrf}

    second_setup = client.post(
        "/api/auth/setup",
        json={"passphrase": "Password!123", "confirm_passphrase": "Password!123"},
    )
    assert second_setup.status_code == 409

    rot = client.post(
        "/api/auth/rotate",
        headers=headers,
        json={
            "current_passphrase": "Password!123",
            "new_passphrase": "NewPassword!456",
            "confirm_passphrase": "NewPassword!456",
        },
    )
    assert rot.status_code == 200

    assert client.post("/api/auth/logout", headers=headers).status_code == 200
    assert client.get("/api/dashboard/summary").status_code == 401

    login_ok = client.post("/api/auth/login", json={"passphrase": "NewPassword!456"})
    assert login_ok.status_code == 200
    new_headers = {"X-CSRF-Token": login_ok.get_json()["csrf_token"]}
    assert client.post("/api/auth/logout", headers=new_headers).status_code == 200

    for _ in range(5):
        bad = client.post("/api/auth/login", json={"passphrase": "wrong-pass"})
        assert bad.status_code == 401
    blocked = client.post("/api/auth/login", json={"passphrase": "NewPassword!456"})
    assert blocked.status_code == 429


def test_csrf_protection_enforced(auth_client: tuple[Any, dict[str, str]]) -> None:
    client, _ = auth_client
    assert client.post("/api/emails/send", json={"to": "a@b.com", "subject": "Hi", "body": "Text"}).status_code == 403
    assert client.put("/api/settings/smtp", json={"host": "smtp.gmail.com"}).status_code == 403
    assert client.delete("/api/emails/history").status_code == 403


def test_smtp_settings_and_test_endpoints(auth_client: tuple[Any, dict[str, str]]) -> None:
    client, headers = auth_client

    get_resp = client.get("/api/settings/smtp")
    assert get_resp.status_code == 200
    assert get_resp.get_json()["vault"]["host"] == "smtp.example.com"
    assert "app_password" not in get_resp.get_json()["vault"]

    put_resp = client.put(
        "/api/settings/smtp",
        headers=headers,
        json={
            "host": "smtp.gmail.com",
            "port": 587,
            "user": "new@gmail.com",
            "sender_name": "Updated",
            "security_mode": "STARTTLS",
            "dry_run": True,
        },
    )
    assert put_resp.status_code == 200
    assert put_resp.get_json()["vault"]["host"] == "smtp.gmail.com"

    test_resp = client.post("/api/settings/smtp/test", headers=headers)
    assert test_resp.status_code == 200
    assert test_resp.get_json()["ok"] is True


def test_email_send_bulk_history_templates_and_jobs_api(auth_client: tuple[Any, dict[str, str]]) -> None:
    client, headers = auth_client

    send_resp = client.post(
        "/api/emails/send",
        headers=headers,
        data={
            "to": "ayoub@example.com",
            "subject": "Hello",
            "body": "Plain text email",
            "attachments": (io.BytesIO(b"attachment data"), "doc.txt"),
        },
        content_type="multipart/form-data",
    )
    assert send_resp.status_code == 200
    assert send_resp.get_json()["status"] == "simulated"

    bad_send = client.post(
        "/api/emails/send",
        headers=headers,
        json={"to": "ayoub@example.com", "subject": "Bad\r\nHeader", "body": "Text"},
    )
    assert bad_send.status_code == 400

    bulk_resp = client.post(
        "/api/emails/bulk",
        headers=headers,
        json={
            "recipients": "ayoub@example.com, AYOUB\nyassine@example.com, YASSINE",
            "subject": "Hi {{name}}",
            "body": "Hello {{name}}",
            "delay_seconds": 0,
        },
    )
    assert bulk_resp.status_code == 202
    deadline = time.time() + 5.0
    while client.get("/api/emails/bulk/status").get_json()["campaign"]["running"] and time.time() < deadline:
        time.sleep(0.05)
    assert client.get("/api/emails/bulk/status").get_json()["campaign"]["succeeded"] == 2

    tpl_create = client.post(
        "/api/templates",
        headers=headers,
        json={"name": "Follow Up", "subject": "Checking in", "body": "Hi {{name}}"},
    )
    assert tpl_create.status_code == 201
    tpl_id = tpl_create.get_json()["template"]["id"]
    assert any(t["id"] == tpl_id for t in client.get("/api/templates").get_json()["templates"])
    assert client.delete(f"/api/templates/{tpl_id}", headers=headers).status_code == 200

    future_iso = (datetime.now(timezone.utc) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    job_create = client.post(
        "/api/jobs",
        headers=headers,
        json={
            "name": "Hourly Ping",
            "recipients": "ops@example.com",
            "subject": "Ping",
            "body": "Running fine",
            "run_at": future_iso,
            "interval_minutes": 60,
        },
    )
    assert job_create.status_code == 201
    job_id = job_create.get_json()["job"]["id"]
    toggle_resp = client.post(f"/api/jobs/{job_id}/toggle", headers=headers)
    assert toggle_resp.status_code == 200
    assert toggle_resp.get_json()["status"] == "paused"
    assert client.delete(f"/api/jobs/{job_id}", headers=headers).status_code == 200

    summary = client.get("/api/dashboard/summary").get_json()
    assert summary["counts"]["simulated"] == 3
    assert summary["counts"]["failed"] == 1

    history = client.get("/api/emails/history?status=simulated").get_json()["logs"]
    assert len(history) == 3

    assert client.delete("/api/emails/history", headers=headers).status_code == 200
    assert client.get("/api/emails/history").get_json()["logs"] == []


def test_retry_failed_email_endpoint(auth_client: tuple[Any, dict[str, str]]) -> None:
    client, headers = auth_client
    client.put(
        "/api/settings/smtp",
        headers=headers,
        json={
            "host": "smtp.example.com",
            "port": 587,
            "user": "sender@example.com",
            "security_mode": "STARTTLS",
            "dry_run": False,
        },
    )
    from unittest.mock import patch

    with patch("app.send_email", side_effect=ValueError("Temporary failure")):
        fail_resp = client.post(
            "/api/emails/send",
            headers=headers,
            json={"to": "retry@example.com", "subject": "Retry Subject", "body": "Retry body"},
        )
        assert fail_resp.status_code == 400

    failed_logs = client.get("/api/emails/history?status=failed").get_json()["logs"]
    assert len(failed_logs) == 1
    assert failed_logs[0]["can_retry"] is True
    log_id = failed_logs[0]["id"]

    client.put(
        "/api/settings/smtp",
        headers=headers,
        json={
            "host": "smtp.example.com",
            "port": 587,
            "user": "sender@example.com",
            "security_mode": "STARTTLS",
            "dry_run": True,
        },
    )

    retry_resp = client.post(f"/api/emails/history/{log_id}/retry", headers=headers)
    assert retry_resp.status_code == 200
    assert retry_resp.get_json()["status"] == "simulated"

    assert client.get("/api/emails/history?status=failed").get_json()["logs"] == []
    assert client.post(f"/api/emails/history/{log_id}/retry", headers=headers).status_code == 400
    assert client.post("/api/emails/history/99999/retry", headers=headers).status_code == 404
