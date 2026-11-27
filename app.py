import hmac
import secrets
import sqlite3
import threading
import time
from datetime import timedelta
from functools import wraps
from pathlib import Path
from typing import Any, Callable

from flask import Flask, Response, jsonify, render_template, request, session
from werkzeug.utils import secure_filename

from automation import AutomationScheduler, AutomationStore, BulkCampaignRunner, parse_bulk_recipients
from security_vault import EnvVault, VaultError
from smtp_engine import SMTPEngineError, parse_address_list, send_email, test_smtp_connection


SESSION_TIMEOUT_SECONDS = 1800
RATE_LIMIT_WINDOW_SECONDS = 300
RATE_LIMIT_MAX_ATTEMPTS = 5
MAX_UPLOAD_CONTENT_LENGTH = 12 * 1024 * 1024


class LoginRateLimiter:
    def __init__(self, max_attempts: int = RATE_LIMIT_MAX_ATTEMPTS, window_seconds: int = RATE_LIMIT_WINDOW_SECONDS) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._attempts: dict[str, list[float]] = {}

    def _prune(self, ip: str, now: float) -> list[float]:
        entries = [t for t in self._attempts.get(ip, []) if now - t < self.window_seconds]
        if entries:
            self._attempts[ip] = entries
        else:
            self._attempts.pop(ip, None)
        return entries

    def is_blocked(self, ip: str) -> bool:
        with self._lock:
            return len(self._prune(ip, time.time())) >= self.max_attempts

    def record_failure(self, ip: str) -> None:
        with self._lock:
            now = time.time()
            entries = self._prune(ip, now)
            entries.append(now)
            self._attempts[ip] = entries

    def reset(self, ip: str) -> None:
        with self._lock:
            self._attempts.pop(ip, None)


class InMemorySessionStore:
    def __init__(self, ttl_seconds: int = SESSION_TIMEOUT_SECONDS) -> None:
        self.ttl_seconds = ttl_seconds
        self._lock = threading.Lock()
        self._sessions: dict[str, dict[str, Any]] = {}

    def create(self, vault_key: bytes) -> tuple[str, str]:
        sid = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(32)
        with self._lock:
            self._cleanup_locked()
            self._sessions[sid] = {
                "vault_key": vault_key,
                "csrf_token": csrf_token,
                "expires_at": time.time() + self.ttl_seconds,
            }
        return sid, csrf_token

    def get(self, sid: str | None) -> dict[str, Any] | None:
        if not sid:
            return None
        with self._lock:
            self._cleanup_locked()
            entry = self._sessions.get(sid)
            if not entry:
                return None
            entry["expires_at"] = time.time() + self.ttl_seconds
            return entry

    def update_key(self, sid: str, new_key: bytes) -> None:
        with self._lock:
            entry = self._sessions.get(sid)
            if entry:
                entry["vault_key"] = new_key

    def destroy(self, sid: str | None) -> None:
        if not sid:
            return
        with self._lock:
            self._sessions.pop(sid, None)

    def get_any_active_key(self) -> bytes | None:
        with self._lock:
            self._cleanup_locked()
            for entry in self._sessions.values():
                return entry["vault_key"]
            return None

    def _cleanup_locked(self) -> None:
        now = time.time()
        expired = [sid for sid, entry in self._sessions.items() if entry["expires_at"] <= now]
        for sid in expired:
            self._sessions.pop(sid, None)


def create_app(env_path: Path | str = ".env", db_path: Path | str = "data/email_automation.db", start_scheduler: bool = True) -> Flask:
    base_dir = Path(__file__).resolve().parent
    app = Flask(
        __name__,
        template_folder=str(base_dir / "templates"),
        static_folder=str(base_dir / "static"),
    )

    vault = EnvVault(env_path=env_path)
    env_cfg = vault.read_env()
    cookie_secure = (env_cfg.get("COOKIE_SECURE") or "false").lower() == "true"

    app.config["SECRET_KEY"] = secrets.token_bytes(32)
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Strict"
    app.config["SESSION_COOKIE_SECURE"] = cookie_secure
    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(seconds=SESSION_TIMEOUT_SECONDS)
    app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_CONTENT_LENGTH

    store = AutomationStore(db_path=db_path)
    sessions = InMemorySessionStore()
    rate_limiter = LoginRateLimiter()
    bulk_runner = BulkCampaignRunner(store=store)
    scheduler = AutomationScheduler(store=store, vault=vault, get_active_key=sessions.get_any_active_key)

    if start_scheduler:
        scheduler.start()

    app.extensions["vault"] = vault
    app.extensions["store"] = store
    app.extensions["sessions"] = sessions
    app.extensions["scheduler"] = scheduler

    def current_session() -> dict[str, Any] | None:
        return sessions.get(session.get("sid"))

    def require_auth(require_csrf: bool = False) -> Callable:
        def decorator(fn: Callable) -> Callable:
            @wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                active = current_session()
                if not active:
                    return jsonify({"error": "Authentication required"}), 401
                if require_csrf:
                    provided = request.headers.get("X-CSRF-Token", "")
                    if not hmac.compare_digest(provided, active["csrf_token"]):
                        return jsonify({"error": "Invalid or missing CSRF token"}), 403
                return fn(active, *args, **kwargs)
            return wrapper
        return decorator

    @app.after_request
    def apply_security_headers(response: Response) -> Response:
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' https://cdn.jsdelivr.net; "
            "style-src 'self' https://cdn.jsdelivr.net; "
            "font-src 'self' https://cdn.jsdelivr.net; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'"
        )
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            response.headers["Pragma"] = "no-cache"
        return response

    @app.get("/")
    def index() -> str:
        return render_template("index.html")

    @app.get("/api/auth/status")
    def auth_status() -> Any:
        active = current_session()
        initialized = vault.is_initialized()
        if active:
            return jsonify(
                {
                    "initialized": initialized,
                    "authenticated": True,
                    "csrf_token": active["csrf_token"],
                    "vault": vault.get_public_status(active["vault_key"]),
                }
            )
        return jsonify(
            {
                "initialized": initialized,
                "authenticated": False,
                "csrf_token": None,
                "vault": vault.get_public_status(None),
            }
        )

    @app.post("/api/auth/setup")
    def auth_setup() -> Any:
        if vault.is_initialized():
            return jsonify({"error": "Vault is already initialized"}), 409
        payload = request.get_json(silent=True) or {}
        passphrase = str(payload.get("passphrase", ""))
        confirm = str(payload.get("confirm_passphrase", ""))
        if passphrase != confirm:
            return jsonify({"error": "Passphrases do not match"}), 400
        smtp_payload = payload.get("smtp")
        smtp_config = smtp_payload if isinstance(smtp_payload, dict) and smtp_payload.get("host") else None
        try:
            key = vault.initialize(passphrase, smtp_config=smtp_config)
        except (VaultError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400
        sid, csrf_token = sessions.create(key)
        session.permanent = True
        session["sid"] = sid
        return jsonify(
            {
                "message": "Vault initialized with hashed passphrase and encrypted .env secrets",
                "csrf_token": csrf_token,
                "vault": vault.get_public_status(key),
            }
        ), 201

    @app.post("/api/auth/login")
    def auth_login() -> Any:
        client_ip = request.remote_addr or "unknown"
        if rate_limiter.is_blocked(client_ip):
            return jsonify({"error": "Too many failed unlock attempts. Try again in 5 minutes."}), 429
        payload = request.get_json(silent=True) or {}
        passphrase = str(payload.get("passphrase", ""))
        try:
            key = vault.unlock(passphrase)
        except VaultError as exc:
            rate_limiter.record_failure(client_ip)
            return jsonify({"error": str(exc)}), 401
        rate_limiter.reset(client_ip)
        sid, csrf_token = sessions.create(key)
        session.permanent = True
        session["sid"] = sid
        return jsonify(
            {
                "message": "Dashboard unlocked",
                "csrf_token": csrf_token,
                "vault": vault.get_public_status(key),
            }
        )

    @app.post("/api/auth/logout")
    @require_auth(require_csrf=True)
    def auth_logout(active: dict[str, Any]) -> Any:
        sessions.destroy(session.get("sid"))
        session.clear()
        return jsonify({"message": "Vault locked and session cleared"})

    @app.post("/api/auth/rotate")
    @require_auth(require_csrf=True)
    def auth_rotate(active: dict[str, Any]) -> Any:
        payload = request.get_json(silent=True) or {}
        current_pw = str(payload.get("current_passphrase", ""))
        new_pw = str(payload.get("new_passphrase", ""))
        confirm_pw = str(payload.get("confirm_passphrase", ""))
        if new_pw != confirm_pw:
            return jsonify({"error": "New passphrases do not match"}), 400
        try:
            new_key = vault.rotate_passphrase(current_pw, new_pw)
        except VaultError as exc:
            return jsonify({"error": str(exc)}), 400
        sid = session.get("sid")
        if sid:
            sessions.update_key(sid, new_key)
        return jsonify(
            {
                "message": "Master passphrase rotated and all .env secrets re-encrypted",
                "vault": vault.get_public_status(new_key),
            }
        )

    @app.get("/api/dashboard/summary")
    @require_auth(require_csrf=False)
    def dashboard_summary(active: dict[str, Any]) -> Any:
        return jsonify(
            {
                "counts": store.get_summary_counts(),
                "vault": vault.get_public_status(active["vault_key"]),
                "campaign": bulk_runner.get_status(),
            }
        )

    @app.get("/api/settings/smtp")
    @require_auth(require_csrf=False)
    def get_smtp_settings(active: dict[str, Any]) -> Any:
        return jsonify({"vault": vault.get_public_status(active["vault_key"])})

    @app.put("/api/settings/smtp")
    @require_auth(require_csrf=True)
    def update_smtp_settings(active: dict[str, Any]) -> Any:
        payload = request.get_json(silent=True) or {}
        try:
            port = int(payload.get("port", 587))
            vault.save_smtp_config(
                key=active["vault_key"],
                host=str(payload.get("host", "")),
                port=port,
                user=str(payload.get("user", "")),
                app_password=payload.get("app_password"),
                sender_name=str(payload.get("sender_name", "")),
                security_mode=str(payload.get("security_mode", "STARTTLS")).upper(),
                dry_run=bool(payload.get("dry_run", False)),
            )
        except (VaultError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify(
            {
                "message": "SMTP configuration encrypted and saved to .env",
                "vault": vault.get_public_status(active["vault_key"]),
            }
        )

    @app.post("/api/settings/smtp/test")
    @require_auth(require_csrf=True)
    def test_smtp_settings(active: dict[str, Any]) -> Any:
        try:
            config = vault.load_smtp_config(active["vault_key"])
            result = test_smtp_connection(config)
            return jsonify(result)
        except (VaultError, SMTPEngineError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/emails/send")
    @require_auth(require_csrf=True)
    def api_send_email(active: dict[str, Any]) -> Any:
        attachments: list[dict[str, Any]] = []
        if request.content_type and request.content_type.startswith("multipart/form-data"):
            to_raw = request.form.get("to", "")
            cc_raw = request.form.get("cc", "")
            bcc_raw = request.form.get("bcc", "")
            subject = request.form.get("subject", "")
            body = request.form.get("body", "")
            for storage in request.files.getlist("attachments"):
                if storage and storage.filename:
                    safe_name = secure_filename(storage.filename) or "attachment.bin"
                    attachments.append(
                        {
                            "filename": safe_name,
                            "content": storage.read(),
                            "mime_type": storage.mimetype or "application/octet-stream",
                        }
                    )
        else:
            payload = request.get_json(silent=True) or {}
            to_raw = payload.get("to", "")
            cc_raw = payload.get("cc", "")
            bcc_raw = payload.get("bcc", "")
            subject = str(payload.get("subject", ""))
            body = str(payload.get("body", ""))

        try:
            to_list = parse_address_list(to_raw)
            cc_list = parse_address_list(cc_raw)
            bcc_list = parse_address_list(bcc_raw)
            config = vault.load_smtp_config(active["vault_key"])
            result = send_email(
                config=config,
                to_addrs=to_list,
                cc_addrs=cc_list,
                bcc_addrs=bcc_list,
                subject=subject,
                body=body,
                attachments=attachments,
            )
            store.log_email(
                ", ".join(to_list),
                subject,
                "single",
                result["status"],
                result["detail"],
                body=body,
                cc=", ".join(cc_list),
                bcc=", ".join(bcc_list),
            )
            return jsonify(result)
        except (VaultError, SMTPEngineError, ValueError) as exc:
            store.log_email(
                str(to_raw)[:200],
                subject[:200],
                "single",
                "failed",
                str(exc),
                body=body,
                cc=str(cc_raw)[:200],
                bcc=str(bcc_raw)[:200],
            )
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/emails/bulk")
    @require_auth(require_csrf=True)
    def api_send_bulk(active: dict[str, Any]) -> Any:
        payload = request.get_json(silent=True) or {}
        raw_recipients = str(payload.get("recipients", ""))
        subject = str(payload.get("subject", "")).strip()
        body = str(payload.get("body", ""))
        try:
            delay_seconds = float(payload.get("delay_seconds", 1.5))
            if not subject:
                raise ValueError("Subject is required")
            entries = parse_bulk_recipients(raw_recipients)
            config = vault.load_smtp_config(active["vault_key"])
            bulk_runner.start(
                smtp_config=config,
                entries=entries,
                subject_template=subject,
                body_template=body,
                delay_seconds=delay_seconds,
            )
            return jsonify({"message": f"Bulk campaign started for {len(entries)} recipient(s)", "campaign": bulk_runner.get_status()}), 202
        except (VaultError, SMTPEngineError, ValueError, RuntimeError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.get("/api/emails/bulk/status")
    @require_auth(require_csrf=False)
    def api_bulk_status(active: dict[str, Any]) -> Any:
        return jsonify({"campaign": bulk_runner.get_status()})

    @app.get("/api/emails/history")
    @require_auth(require_csrf=False)
    def api_email_history(active: dict[str, Any]) -> Any:
        status_filter = request.args.get("status", "").strip()
        query = request.args.get("q", "").strip()
        return jsonify({"logs": store.list_logs(status=status_filter, query=query)})

    @app.delete("/api/emails/history")
    @require_auth(require_csrf=True)
    def api_clear_history(active: dict[str, Any]) -> Any:
        store.clear_logs()
        return jsonify({"message": "Delivery history cleared"})

    @app.post("/api/emails/history/<int:log_id>/retry")
    @require_auth(require_csrf=True)
    def api_retry_email(active: dict[str, Any], log_id: int) -> Any:
        entry = store.get_log(log_id)
        if not entry:
            return jsonify({"error": "Email log entry not found"}), 404
        if entry["status"] != "failed":
            return jsonify({"error": "Only failed emails can be retried"}), 400
        if not entry["body"]:
            return jsonify({"error": "Original message body was not saved for this entry"}), 400
        try:
            to_list = parse_address_list(entry["recipients"])
            cc_list = parse_address_list(entry["cc"])
            bcc_list = parse_address_list(entry["bcc"])
            config = vault.load_smtp_config(active["vault_key"])
            result = send_email(
                config=config,
                to_addrs=to_list,
                cc_addrs=cc_list,
                bcc_addrs=bcc_list,
                subject=entry["subject"],
                body=entry["body"],
            )
            store.update_log_result(log_id, result["status"], result["detail"])
            return jsonify(result)
        except (VaultError, SMTPEngineError, ValueError) as exc:
            store.update_log_result(log_id, "failed", str(exc))
            return jsonify({"error": str(exc)}), 400

    @app.get("/api/templates")
    @require_auth(require_csrf=False)
    def api_list_templates(active: dict[str, Any]) -> Any:
        return jsonify({"templates": store.list_templates()})

    @app.post("/api/templates")
    @require_auth(require_csrf=True)
    def api_save_template(active: dict[str, Any]) -> Any:
        payload = request.get_json(silent=True) or {}
        try:
            template_id = payload.get("id")
            saved = store.save_template(
                name=str(payload.get("name", "")),
                subject=str(payload.get("subject", "")),
                body=str(payload.get("body", "")),
                template_id=int(template_id) if template_id is not None else None,
            )
            return jsonify({"template": saved}), 201
        except (ValueError, sqlite3.IntegrityError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.delete("/api/templates/<int:template_id>")
    @require_auth(require_csrf=True)
    def api_delete_template(active: dict[str, Any], template_id: int) -> Any:
        store.delete_template(template_id)
        return jsonify({"message": "Template deleted"})

    @app.get("/api/jobs")
    @require_auth(require_csrf=False)
    def api_list_jobs(active: dict[str, Any]) -> Any:
        return jsonify({"jobs": store.list_jobs()})

    @app.post("/api/jobs")
    @require_auth(require_csrf=True)
    def api_create_job(active: dict[str, Any]) -> Any:
        payload = request.get_json(silent=True) or {}
        try:
            job = store.create_job(
                name=str(payload.get("name", "")),
                recipients=str(payload.get("recipients", "")),
                subject=str(payload.get("subject", "")),
                body=str(payload.get("body", "")),
                run_at_iso=str(payload.get("run_at", "")),
                interval_minutes=int(payload.get("interval_minutes", 0)),
            )
            return jsonify({"job": job}), 201
        except (ValueError, SMTPEngineError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/jobs/<int:job_id>/toggle")
    @require_auth(require_csrf=True)
    def api_toggle_job(active: dict[str, Any], job_id: int) -> Any:
        try:
            next_status = store.toggle_job(job_id)
            return jsonify({"status": next_status})
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 404

    @app.delete("/api/jobs/<int:job_id>")
    @require_auth(require_csrf=True)
    def api_delete_job(active: dict[str, Any], job_id: int) -> Any:
        store.delete_job(job_id)
        return jsonify({"message": "Scheduled job deleted"})

    return app


if __name__ == "__main__":
    app_instance = create_app()
    vault_cfg = EnvVault().read_env()
    host = vault_cfg.get("APP_HOST") or "127.0.0.1"
    port = int(vault_cfg.get("APP_PORT") or "5000")
    app_instance.run(host=host, port=port, debug=False)
