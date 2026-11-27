import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from security_vault import EnvVault, VaultError
from smtp_engine import SMTPEngineError, parse_address_list, send_email, validate_email_address


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso_utc(raw: str) -> datetime:
    cleaned = raw.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def render_variables(text: str, variables: dict[str, str]) -> str:
    rendered = text
    for key, value in variables.items():
        rendered = rendered.replace("{{" + key + "}}", value)
    return rendered


class AutomationStore:
    def __init__(self, db_path: Path | str = "data/email_automation.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS email_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    recipients TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    status TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    body TEXT NOT NULL DEFAULT '',
                    cc TEXT NOT NULL DEFAULT '',
                    bcc TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS templates (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    subject TEXT NOT NULL,
                    body TEXT NOT NULL,
                    is_html INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS scheduled_jobs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    recipients TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    body TEXT NOT NULL,
                    is_html INTEGER NOT NULL DEFAULT 0,
                    run_at TEXT NOT NULL,
                    interval_minutes INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'active',
                    last_run_at TEXT,
                    last_result TEXT,
                    created_at TEXT NOT NULL
                );
                """
            )
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(email_logs)").fetchall()}
            for col_name in ("body", "cc", "bcc"):
                if col_name not in cols:
                    conn.execute(f"ALTER TABLE email_logs ADD COLUMN {col_name} TEXT NOT NULL DEFAULT ''")
            count = conn.execute("SELECT COUNT(*) FROM templates").fetchone()[0]
            if count == 0:
                now = utc_now_iso()
                conn.executemany(
                    "INSERT INTO templates (name, subject, body, updated_at) VALUES (?, ?, ?, ?)",
                    [
                        (
                            "Welcome Onboarding",
                            "Welcome aboard, {{name}}!",
                            "Hello {{name}},\n\nWelcome to our platform. Your account is ready and active.\n\nBest regards,\nAutomation Team",
                            now,
                        ),
                        (
                            "Weekly Status Digest",
                            "Weekly Automated Report",
                            "Hello {{name}},\n\nHere is your automated weekly summary delivered securely via SMTP.\n\nBest regards,\nOperations",
                            now,
                        ),
                    ],
                )

    def log_email(
        self,
        recipients: str,
        subject: str,
        mode: str,
        status: str,
        detail: str,
        body: str = "",
        cc: str = "",
        bcc: str = "",
    ) -> int:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO email_logs (recipients, subject, mode, status, detail, body, cc, bcc, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (recipients, subject, mode, status, detail, body, cc, bcc, utc_now_iso()),
            )
            return int(cur.lastrowid)

    def get_log(self, log_id: int) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM email_logs WHERE id = ?", (log_id,)).fetchone()
            return dict(row) if row else None

    def update_log_result(self, log_id: int, status: str, detail: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE email_logs SET status = ?, detail = ?, created_at = ? WHERE id = ?",
                (status, detail, utc_now_iso(), log_id),
            )

    def list_logs(self, status: str = "", query: str = "", limit: int = 100) -> list[dict[str, Any]]:
        sql = "SELECT id, recipients, subject, mode, status, detail, cc, bcc, body, created_at FROM email_logs WHERE 1=1"
        params: list[Any] = []
        if status in {"sent", "simulated", "failed"}:
            sql += " AND status = ?"
            params.append(status)
        if query:
            like = f"%{query}%"
            sql += " AND (recipients LIKE ? OR subject LIKE ? OR detail LIKE ?)"
            params.extend([like, like, like])
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(min(max(limit, 1), 500))
        with self._lock, self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [
                {
                    "id": r["id"],
                    "recipients": r["recipients"],
                    "subject": r["subject"],
                    "mode": r["mode"],
                    "status": r["status"],
                    "detail": r["detail"],
                    "cc": r["cc"],
                    "bcc": r["bcc"],
                    "can_retry": bool(r["status"] == "failed" and r["body"]),
                    "created_at": r["created_at"],
                }
                for r in rows
            ]

    def clear_logs(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM email_logs")

    def get_summary_counts(self) -> dict[str, int]:
        with self._lock, self._connect() as conn:
            sent = conn.execute("SELECT COUNT(*) FROM email_logs WHERE status = 'sent'").fetchone()[0]
            simulated = conn.execute("SELECT COUNT(*) FROM email_logs WHERE status = 'simulated'").fetchone()[0]
            failed = conn.execute("SELECT COUNT(*) FROM email_logs WHERE status = 'failed'").fetchone()[0]
            active_jobs = conn.execute("SELECT COUNT(*) FROM scheduled_jobs WHERE status = 'active'").fetchone()[0]
            templates_count = conn.execute("SELECT COUNT(*) FROM templates").fetchone()[0]
            return {
                "sent": int(sent),
                "simulated": int(simulated),
                "failed": int(failed),
                "active_jobs": int(active_jobs),
                "templates_count": int(templates_count),
            }

    def list_templates(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM templates ORDER BY updated_at DESC").fetchall()
            return [
                {
                    "id": r["id"],
                    "name": r["name"],
                    "subject": r["subject"],
                    "body": r["body"],
                    "updated_at": r["updated_at"],
                }
                for r in rows
            ]

    def save_template(self, name: str, subject: str, body: str, template_id: int | None = None) -> dict[str, Any]:
        clean_name = name.strip()
        clean_subject = subject.strip()
        if not clean_name or not clean_subject:
            raise ValueError("Template name and subject are required")
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            if template_id is not None:
                conn.execute(
                    "UPDATE templates SET name = ?, subject = ?, body = ?, updated_at = ? WHERE id = ?",
                    (clean_name, clean_subject, body, now, template_id),
                )
                row_id = template_id
            else:
                cur = conn.execute(
                    "INSERT INTO templates (name, subject, body, updated_at) VALUES (?, ?, ?, ?)",
                    (clean_name, clean_subject, body, now),
                )
                row_id = int(cur.lastrowid)
        return {
            "id": row_id,
            "name": clean_name,
            "subject": clean_subject,
            "body": body,
            "updated_at": now,
        }

    def delete_template(self, template_id: int) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM templates WHERE id = ?", (template_id,))

    def list_jobs(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM scheduled_jobs ORDER BY id DESC").fetchall()
            return [
                {
                    "id": r["id"],
                    "name": r["name"],
                    "recipients": r["recipients"],
                    "subject": r["subject"],
                    "body": r["body"],
                    "run_at": r["run_at"],
                    "interval_minutes": int(r["interval_minutes"]),
                    "status": r["status"],
                    "last_run_at": r["last_run_at"],
                    "last_result": r["last_result"],
                    "created_at": r["created_at"],
                }
                for r in rows
            ]

    def create_job(
        self,
        name: str,
        recipients: str,
        subject: str,
        body: str,
        run_at_iso: str,
        interval_minutes: int = 0,
    ) -> dict[str, Any]:
        clean_name = name.strip()
        if not clean_name:
            raise ValueError("Job name is required")
        valid_addrs = parse_address_list(recipients)
        if not valid_addrs:
            raise ValueError("At least one valid recipient email is required")
        if interval_minutes < 0 or interval_minutes > 43200:
            raise ValueError("Interval must be between 0 and 43200 minutes")
        run_dt = parse_iso_utc(run_at_iso)
        normalized_run_at = run_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        now = utc_now_iso()
        joined = ", ".join(valid_addrs)
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO scheduled_jobs (name, recipients, subject, body, run_at, interval_minutes, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 'active', ?)
                """,
                (clean_name, joined, subject.strip(), body, normalized_run_at, interval_minutes, now),
            )
            job_id = int(cur.lastrowid)
        return {
            "id": job_id,
            "name": clean_name,
            "recipients": joined,
            "subject": subject.strip(),
            "body": body,
            "run_at": normalized_run_at,
            "interval_minutes": interval_minutes,
            "status": "active",
            "last_run_at": None,
            "last_result": None,
            "created_at": now,
        }

    def toggle_job(self, job_id: int) -> str:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT status FROM scheduled_jobs WHERE id = ?", (job_id,)).fetchone()
            if not row:
                raise ValueError("Job not found")
            next_status = "paused" if row["status"] == "active" else "active"
            conn.execute("UPDATE scheduled_jobs SET status = ? WHERE id = ?", (next_status, job_id))
            return next_status

    def delete_job(self, job_id: int) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM scheduled_jobs WHERE id = ?", (job_id,))

    def fetch_due_jobs(self) -> list[dict[str, Any]]:
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM scheduled_jobs WHERE status = 'active' AND run_at <= ? ORDER BY run_at ASC",
                (now,),
            ).fetchall()
            return [dict(r) for r in rows]

    def mark_job_executed(self, job_id: int, interval_minutes: int, result_text: str, failed: bool = False) -> None:
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock, self._connect() as conn:
            if interval_minutes > 0:
                next_run = (now_dt + timedelta(minutes=interval_minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
                conn.execute(
                    "UPDATE scheduled_jobs SET run_at = ?, last_run_at = ?, last_result = ?, status = 'active' WHERE id = ?",
                    (next_run, now_iso, result_text, job_id),
                )
            else:
                final_status = "failed" if failed else "completed"
                conn.execute(
                    "UPDATE scheduled_jobs SET last_run_at = ?, last_result = ?, status = ? WHERE id = ?",
                    (now_iso, result_text, final_status, job_id),
                )


class BulkCampaignRunner:
    def __init__(self, store: AutomationStore) -> None:
        self.store = store
        self._lock = threading.Lock()
        self._state: dict[str, Any] = {
            "running": False,
            "total": 0,
            "processed": 0,
            "succeeded": 0,
            "failed": 0,
            "started_at": None,
            "finished_at": None,
            "last_error": "",
        }

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._state)

    def start(
        self,
        smtp_config: dict[str, Any],
        entries: list[dict[str, str]],
        subject_template: str,
        body_template: str,
        delay_seconds: float,
    ) -> None:
        with self._lock:
            if self._state["running"]:
                raise RuntimeError("A bulk campaign is already running")
            self._state = {
                "running": True,
                "total": len(entries),
                "processed": 0,
                "succeeded": 0,
                "failed": 0,
                "started_at": utc_now_iso(),
                "finished_at": None,
                "last_error": "",
            }

        thread = threading.Thread(
            target=self._run_worker,
            args=(smtp_config, entries, subject_template, body_template, delay_seconds),
            daemon=True,
        )
        thread.start()

    def _run_worker(
        self,
        smtp_config: dict[str, Any],
        entries: list[dict[str, str]],
        subject_template: str,
        body_template: str,
        delay_seconds: float,
    ) -> None:
        clamped_delay = max(0.0, min(delay_seconds, 30.0))
        for idx, entry in enumerate(entries):
            email = entry["email"]
            variables = {"name": entry.get("name") or email.split("@")[0], "email": email}
            rendered_subject = render_variables(subject_template, variables)
            rendered_body = render_variables(body_template, variables)
            try:
                result = send_email(
                    config=smtp_config,
                    to_addrs=[email],
                    subject=rendered_subject,
                    body=rendered_body,
                )
                self.store.log_email(email, rendered_subject, "bulk", result["status"], result["detail"], body=rendered_body)
                with self._lock:
                    self._state["processed"] += 1
                    self._state["succeeded"] += 1
            except (SMTPEngineError, ValueError) as exc:
                self.store.log_email(email, rendered_subject, "bulk", "failed", str(exc), body=rendered_body)
                with self._lock:
                    self._state["processed"] += 1
                    self._state["failed"] += 1
                    self._state["last_error"] = str(exc)
            if idx < len(entries) - 1 and clamped_delay > 0:
                time.sleep(clamped_delay)

        with self._lock:
            self._state["running"] = False
            self._state["finished_at"] = utc_now_iso()


def parse_bulk_recipients(raw_text: str) -> list[dict[str, str]]:
    entries: list[dict[str, str]] = []
    seen: set[str] = set()
    for line in raw_text.splitlines():
        cleaned = line.strip()
        if not cleaned:
            continue
        parts = [p.strip() for p in cleaned.split(",", 1)]
        email = validate_email_address(parts[0])
        name = parts[1] if len(parts) > 1 and parts[1] else email.split("@")[0]
        lower_email = email.lower()
        if lower_email not in seen:
            seen.add(lower_email)
            entries.append({"email": email, "name": name})
    if not entries:
        raise SMTPEngineError("No valid recipients found")
    return entries


class AutomationScheduler:
    def __init__(
        self,
        store: AutomationStore,
        vault: EnvVault,
        get_active_key: Callable[[], bytes | None],
        poll_interval: float = 5.0,
    ) -> None:
        self.store = store
        self.vault = vault
        self.get_active_key = get_active_key
        self.poll_interval = poll_interval
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            self.run_once()
            self._stop_event.wait(self.poll_interval)

    def run_once(self) -> None:
        key = self.get_active_key()
        if key is None:
            return
        due_jobs = self.store.fetch_due_jobs()
        if not due_jobs:
            return
        try:
            smtp_config = self.vault.load_smtp_config(key)
        except VaultError:
            return
        for job in due_jobs:
            recipients = parse_address_list(job["recipients"])
            try:
                res = send_email(
                    config=smtp_config,
                    to_addrs=recipients,
                    subject=job["subject"],
                    body=job["body"],
                )
                self.store.log_email(job["recipients"], job["subject"], "scheduled", res["status"], res["detail"], body=job["body"])
                self.store.mark_job_executed(job["id"], int(job["interval_minutes"]), res["detail"], failed=False)
            except (SMTPEngineError, ValueError) as exc:
                self.store.log_email(job["recipients"], job["subject"], "scheduled", "failed", str(exc), body=job["body"])
                self.store.mark_job_executed(job["id"], int(job["interval_minutes"]), str(exc), failed=True)
