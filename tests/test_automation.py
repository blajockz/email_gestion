import time
from datetime import datetime, timedelta, timezone

import pytest

from automation import (
    AutomationScheduler,
    AutomationStore,
    BulkCampaignRunner,
    parse_bulk_recipients,
    parse_iso_utc,
    render_variables,
    utc_now_iso,
)
from security_vault import EnvVault
from smtp_engine import SMTPEngineError


def test_time_helpers_and_render_variables() -> None:
    now_iso = utc_now_iso()
    assert now_iso.endswith("Z")
    parsed_z = parse_iso_utc(now_iso)
    assert parsed_z.tzinfo == timezone.utc

    parsed_offset = parse_iso_utc("2026-05-01T14:00:00+02:00")
    assert parsed_offset.hour == 12

    parsed_naive = parse_iso_utc("2026-05-01T10:30:00")
    assert parsed_naive.tzinfo == timezone.utc

    rendered = render_variables("Hi {{name}}, contact {{email}}", {"name": "YASSINE", "email": "yassine@example.com"})
    assert rendered == "Hi YASSINE, contact yassine@example.com"


def test_parse_bulk_recipients_and_deduplication() -> None:
    raw = "ayoub@example.com, AYOUB\nyassine@example.com\nAYOUB@example.com, Duplicate\n\n"
    entries = parse_bulk_recipients(raw)
    assert entries == [
        {"email": "ayoub@example.com", "name": "AYOUB"},
        {"email": "yassine@example.com", "name": "yassine"},
    ]

    with pytest.raises(SMTPEngineError):
        parse_bulk_recipients("   \n  ")


def test_store_logs_filtering_and_summary(store: AutomationStore) -> None:
    store.log_email("a@example.com", "Welcome", "single", "sent", "Delivered", body="Hi")
    store.log_email("b@example.com", "Dry Test", "bulk", "simulated", "Dry-run", body="Hi")
    failed_id = store.log_email("c@example.com", "Bounce", "scheduled", "failed", "SMTP error", body="Retry me")

    assert len(store.list_logs()) == 3
    assert len(store.list_logs(status="sent")) == 1
    assert len(store.list_logs(query="Bounce")) == 1

    fetched = store.get_log(failed_id)
    assert fetched is not None
    assert fetched["body"] == "Retry me"

    store.update_log_result(failed_id, "sent", "Delivered on retry")
    updated = store.get_log(failed_id)
    assert updated is not None
    assert updated["status"] == "sent"

    counts = store.get_summary_counts()
    assert counts["sent"] == 2
    assert counts["simulated"] == 1
    assert counts["failed"] == 0
    assert counts["templates_count"] == 2

    store.clear_logs()
    assert store.list_logs() == []


def test_store_templates_crud(store: AutomationStore) -> None:
    initial = store.list_templates()
    assert len(initial) == 2

    created = store.save_template("Invoice", "Invoice Ready", "Hello {{name}}")
    assert created["id"] > 0
    assert created["name"] == "Invoice"

    updated = store.save_template("Invoice v2", "Updated Subject", "Updated Body", template_id=created["id"])
    assert updated["id"] == created["id"]
    assert updated["name"] == "Invoice v2"

    with pytest.raises(ValueError):
        store.save_template("", "Sub", "Body")

    store.delete_template(created["id"])
    names = [t["name"] for t in store.list_templates()]
    assert "Invoice v2" not in names


def test_store_scheduled_jobs_lifecycle(store: AutomationStore) -> None:
    past = (datetime.now(timezone.utc) - timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    future = (datetime.now(timezone.utc) + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")

    due_job = store.create_job("Past Job", "a@example.com", "Sub", "Body", past, interval_minutes=0)
    rec_job = store.create_job("Recurring", "b@example.com", "Sub", "Body", past, interval_minutes=30)
    later_job = store.create_job("Future Job", "c@example.com", "Sub", "Body", future, interval_minutes=0)

    due_ids = [j["id"] for j in store.fetch_due_jobs()]
    assert due_job["id"] in due_ids
    assert rec_job["id"] in due_ids
    assert later_job["id"] not in due_ids

    assert store.toggle_job(later_job["id"]) == "paused"
    assert store.toggle_job(later_job["id"]) == "active"

    store.mark_job_executed(due_job["id"], 0, "OK", failed=False)
    store.mark_job_executed(rec_job["id"], 30, "OK", failed=False)

    jobs_by_id = {j["id"]: j for j in store.list_jobs()}
    assert jobs_by_id[due_job["id"]]["status"] == "completed"
    assert jobs_by_id[rec_job["id"]]["status"] == "active"
    assert parse_iso_utc(jobs_by_id[rec_job["id"]]["run_at"]) > datetime.now(timezone.utc)

    store.delete_job(later_job["id"])
    assert later_job["id"] not in {j["id"] for j in store.list_jobs()}


def test_bulk_campaign_runner(store: AutomationStore) -> None:
    runner = BulkCampaignRunner(store=store)
    entries = [
        {"email": "ayoub@example.com", "name": "AYOUB"},
        {"email": "yassine@example.com", "name": "YASSINE"},
    ]
    runner.start(
        smtp_config={"dry_run": True},
        entries=entries,
        subject_template="Hi {{name}}",
        body_template="Body for {{email}}",
        delay_seconds=0.0,
    )
    deadline = time.time() + 5.0
    while runner.get_status()["running"] and time.time() < deadline:
        time.sleep(0.05)

    status = runner.get_status()
    assert status["running"] is False
    assert status["total"] == 2
    assert status["succeeded"] == 2
    assert status["failed"] == 0
    assert len(store.list_logs(status="simulated")) == 2


def test_automation_scheduler_run_once(store: AutomationStore, vault: EnvVault) -> None:
    key = vault.initialize(
        "SchedulerPass!2026",
        smtp_config={
            "host": "smtp.example.com",
            "port": 587,
            "user": "bot@example.com",
            "app_password": "app-password",
            "sender_name": "Bot",
            "security_mode": "STARTTLS",
            "dry_run": True,
        },
    )
    past = (datetime.now(timezone.utc) - timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    job = store.create_job("Auto Send", "user@example.com", "Scheduled", "Hello", past, interval_minutes=0)

    locked_scheduler = AutomationScheduler(store=store, vault=vault, get_active_key=lambda: None)
    locked_scheduler.run_once()
    assert store.list_jobs()[0]["status"] == "active"

    unlocked_scheduler = AutomationScheduler(store=store, vault=vault, get_active_key=lambda: key)
    unlocked_scheduler.run_once()
    jobs = {j["id"]: j for j in store.list_jobs()}
    assert jobs[job["id"]]["status"] == "completed"
    assert len(store.list_logs(status="simulated")) == 1
