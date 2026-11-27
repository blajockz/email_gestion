import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import streamlit as st

from automation import (
    AutomationScheduler,
    AutomationStore,
    parse_bulk_recipients,
    render_variables,
)
from security_vault import ENV_KEYS_ORDER, EnvVault, VaultError
from smtp_engine import SMTPEngineError, parse_address_list, send_email, test_smtp_connection


ENV_FILE = Path(".env")
DB_FILE = Path("data/email_automation.db")
ACTIVE_KEY_HOLDER: dict[str, bytes | None] = {"key": None}


def sync_streamlit_secrets(vault: EnvVault) -> None:
    if vault.is_initialized():
        return
    try:
        secrets_obj = st.secrets
        if not secrets_obj:
            return
        values: dict[str, str] = {}
        for key in ENV_KEYS_ORDER:
            if key in secrets_obj:
                values[key] = str(secrets_obj[key])
        if values.get("DASHBOARD_PASSWORD_HASH") and values.get("VAULT_KDF_SALT"):
            vault.write_env(values)
    except Exception:
        return


@st.cache_resource
def get_services() -> tuple[EnvVault, AutomationStore, AutomationScheduler]:
    vault = EnvVault(env_path=ENV_FILE)
    sync_streamlit_secrets(vault)
    store = AutomationStore(db_path=DB_FILE)
    scheduler = AutomationScheduler(
        store=store,
        vault=vault,
        get_active_key=lambda: ACTIVE_KEY_HOLDER["key"],
    )
    scheduler.start()
    return vault, store, scheduler


def set_session_key(key: bytes | None) -> None:
    st.session_state["vault_key"] = key
    ACTIVE_KEY_HOLDER["key"] = key


def get_session_key() -> bytes | None:
    key = st.session_state.get("vault_key")
    if isinstance(key, bytes):
        ACTIVE_KEY_HOLDER["key"] = key
        return key
    return None


def format_status_label(status: str) -> str:
    labels = {
        "sent": "Delivered",
        "simulated": "Test",
        "failed": "Failed",
        "active": "Active",
        "paused": "Paused",
        "completed": "Completed",
    }
    return labels.get(status, status)


def render_auth_gate(vault: EnvVault) -> None:
    col_l, col_c, col_r = st.columns([1, 2, 1])
    with col_c:
        st.title("MailVault")
        if vault.is_initialized():
            st.caption("Sign in to manage and send your emails.")
            with st.form("login_form"):
                passphrase = st.text_input("Password", type="password", placeholder="Enter your password")
                submitted = st.form_submit_button("Sign In", type="primary", use_container_width=True)
                if submitted:
                    try:
                        key = vault.unlock(passphrase)
                        set_session_key(key)
                        st.rerun()
                    except VaultError as exc:
                        st.error(str(exc))
        else:
            st.caption("Create a password to protect your dashboard and keep your email settings safe.")
            with st.form("setup_form"):
                passphrase = st.text_input("Create Password", type="password", placeholder="At least 8 characters")
                confirm = st.text_input("Confirm Password", type="password", placeholder="Repeat your password")
                include_smtp = st.checkbox("Connect an email account now (optional)")
                host = ""
                port = 587
                security_mode = "STARTTLS"
                user = ""
                app_pw = ""
                dry_run = True
                if include_smtp:
                    c1, c2 = st.columns([2, 1])
                    host = c1.text_input("Mail Server", value="smtp.gmail.com")
                    port = int(c2.number_input("Port", min_value=1, max_value=65535, value=587))
                    security_mode = st.selectbox("Security", ["STARTTLS", "SSL", "PLAIN"], index=1 if port == 465 else 0)
                    user = st.text_input("Email Address", placeholder="ayoub@gmail.com")
                    app_pw = st.text_input("App Password", type="password")
                    dry_run = st.checkbox("Start in Test Mode (no real emails sent)", value=True)
                submitted = st.form_submit_button("Get Started", type="primary", use_container_width=True)
                if submitted:
                    if passphrase != confirm:
                        st.error("Passwords do not match.")
                    else:
                        smtp_cfg = None
                        if include_smtp and host.strip():
                            smtp_cfg = {
                                "host": host.strip(),
                                "port": port,
                                "user": user.strip(),
                                "app_password": app_pw,
                                "sender_name": "",
                                "security_mode": "SSL" if port == 465 and security_mode == "STARTTLS" else security_mode,
                                "dry_run": dry_run,
                            }
                        try:
                            key = vault.initialize(passphrase, smtp_config=smtp_cfg)
                            set_session_key(key)
                            st.rerun()
                        except (VaultError, ValueError) as exc:
                            st.error(str(exc))


def render_compose_tab(vault: EnvVault, store: AutomationStore, key: bytes, templates: list[dict[str, Any]]) -> None:
    tpl_options = ["None"] + [t["name"] for t in templates]
    selected_tpl = st.selectbox("Use Template", tpl_options, key="compose_tpl_select")
    if selected_tpl != "None":
        tpl = next((t for t in templates if t["name"] == selected_tpl), None)
        if tpl and st.session_state.get("last_compose_tpl") != selected_tpl:
            st.session_state["compose_subject"] = tpl["subject"]
            st.session_state["compose_body"] = tpl["body"]
            st.session_state["last_compose_tpl"] = selected_tpl

    with st.form("compose_form"):
        to_raw = st.text_input("To", value=st.session_state.get("compose_to", ""), placeholder="ayoub@example.com, yassine@example.com")
        c1, c2 = st.columns(2)
        cc_raw = c1.text_input("CC", value=st.session_state.get("compose_cc", ""), placeholder="Optional")
        bcc_raw = c2.text_input("BCC", value=st.session_state.get("compose_bcc", ""), placeholder="Optional")
        subject = st.text_input("Subject", value=st.session_state.get("compose_subject", ""), placeholder="Subject line")
        body = st.text_area("Message", value=st.session_state.get("compose_body", ""), height=200, placeholder="Write your message...")
        uploads = st.file_uploader("Attachments", accept_multiple_files=True)
        send_clicked = st.form_submit_button("Send Email", type="primary")

    if send_clicked:
        attachments = [
            {
                "filename": f.name,
                "content": f.getvalue(),
                "mime_type": f.type or "application/octet-stream",
            }
            for f in (uploads or [])
        ]
        try:
            to_list = parse_address_list(to_raw)
            cc_list = parse_address_list(cc_raw)
            bcc_list = parse_address_list(bcc_raw)
            cfg = vault.load_smtp_config(key)
            res = send_email(
                config=cfg,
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
                res["status"],
                res["detail"],
                body=body,
                cc=", ".join(cc_list),
                bcc=", ".join(bcc_list),
            )
            for k in ("compose_to", "compose_cc", "compose_bcc", "compose_subject", "compose_body", "last_compose_tpl"):
                st.session_state.pop(k, None)
            if res["status"] == "simulated":
                st.info("Test send complete. Test Mode is on, so no real email was delivered.")
            else:
                st.success(res["detail"])
            st.rerun()
        except (VaultError, SMTPEngineError, ValueError) as exc:
            store.log_email(
                to_raw[:200],
                subject[:200],
                "single",
                "failed",
                str(exc),
                body=body,
                cc=cc_raw[:200],
                bcc=bcc_raw[:200],
            )
            st.error(str(exc))


def render_bulk_tab(vault: EnvVault, store: AutomationStore, key: bytes, templates: list[dict[str, Any]]) -> None:
    tpl_options = ["None"] + [t["name"] for t in templates]
    selected_tpl = st.selectbox("Use Template", tpl_options, key="bulk_tpl_select")
    default_subject = ""
    default_body = ""
    if selected_tpl != "None":
        tpl = next((t for t in templates if t["name"] == selected_tpl), None)
        if tpl:
            default_subject = tpl["subject"]
            default_body = tpl["body"]

    with st.form("bulk_form"):
        recipients_raw = st.text_area(
            "Recipients (one per line: email, name)",
            height=130,
            placeholder="ayoub@example.com, AYOUB\nyassine@example.com, YASSINE",
        )
        delay_seconds = st.number_input("Pause Between Emails (seconds)", min_value=0.0, max_value=30.0, value=1.0, step=0.5)
        subject_tpl = st.text_input("Subject", value=default_subject, placeholder="Hello {{name}}, here is your update")
        body_tpl = st.text_area("Message", value=default_body, height=160, placeholder="Hi {{name}},")
        start_clicked = st.form_submit_button("Send to All", type="primary")

    if start_clicked:
        try:
            if not subject_tpl.strip():
                raise ValueError("Subject is required.")
            entries = parse_bulk_recipients(recipients_raw)
            cfg = vault.load_smtp_config(key)
            progress = st.progress(0)
            succeeded = 0
            failed = 0
            for idx, entry in enumerate(entries):
                email = entry["email"]
                variables = {"name": entry.get("name") or email.split("@")[0], "email": email}
                rendered_subject = render_variables(subject_tpl, variables)
                rendered_body = render_variables(body_tpl, variables)
                try:
                    res = send_email(config=cfg, to_addrs=[email], subject=rendered_subject, body=rendered_body)
                    store.log_email(email, rendered_subject, "bulk", res["status"], res["detail"], body=rendered_body)
                    succeeded += 1
                except (SMTPEngineError, ValueError) as exc:
                    store.log_email(email, rendered_subject, "bulk", "failed", str(exc), body=rendered_body)
                    failed += 1
                progress.progress((idx + 1) / len(entries))
                if idx < len(entries) - 1 and delay_seconds > 0:
                    time.sleep(float(delay_seconds))
            if failed:
                st.warning(f"Finished: {succeeded} sent, {failed} failed. Check Activity to retry failed items.")
            else:
                st.success(f"Finished: {succeeded} email(s) processed.")
            st.rerun()
        except (VaultError, SMTPEngineError, ValueError) as exc:
            st.error(str(exc))


def render_scheduled_tab(store: AutomationStore) -> None:
    col_form, col_list = st.columns([1, 1.4])
    with col_form:
        st.subheader("Schedule an Email")
        default_dt = datetime.now() + timedelta(minutes=10)
        with st.form("job_form"):
            name = st.text_input("Title", placeholder="Weekly reminder")
            recipients = st.text_input("Recipients", placeholder="ayoub@example.com, yassine@example.com")
            c1, c2 = st.columns(2)
            run_date = c1.date_input("Send Date", value=default_dt.date())
            run_time = c2.time_input("Send Time", value=default_dt.time().replace(second=0, microsecond=0))
            interval_map = {
                "Once": 0,
                "Every 15 minutes": 15,
                "Every hour": 60,
                "Every 6 hours": 360,
                "Every day": 1440,
                "Every week": 10080,
            }
            repeat_label = st.selectbox("Repeat", list(interval_map.keys()))
            subject = st.text_input("Subject", placeholder="Subject line")
            body = st.text_area("Message", height=120, placeholder="Write your message...")
            create_clicked = st.form_submit_button("Schedule Email", type="primary", use_container_width=True)

        if create_clicked:
            try:
                local_dt = datetime.combine(run_date, run_time).astimezone()
                utc_iso = local_dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                store.create_job(
                    name=name,
                    recipients=recipients,
                    subject=subject,
                    body=body,
                    run_at_iso=utc_iso,
                    interval_minutes=interval_map[repeat_label],
                )
                st.success("Email scheduled.")
                st.rerun()
            except (ValueError, SMTPEngineError) as exc:
                st.error(str(exc))

    with col_list:
        st.subheader("Scheduled Emails")
        jobs = store.list_jobs()
        if not jobs:
            st.info("No scheduled emails yet.")
            return
        for job in jobs:
            with st.container(border=True):
                h1, h2 = st.columns([3, 1])
                h1.markdown(f"**{job['name']}** — `{format_status_label(job['status'])}`")
                h1.caption(f"To: {job['recipients']} | Next send (UTC): {job['run_at']}")
                if job.get("last_result"):
                    h1.caption(f"Last note: {job['last_result']}")
                with h2:
                    if job["status"] in {"active", "paused"}:
                        btn_label = "Pause" if job["status"] == "active" else "Resume"
                        if st.button(btn_label, key=f"toggle_job_{job['id']}", use_container_width=True):
                            store.toggle_job(job["id"])
                            st.rerun()
                    if st.button("Delete", key=f"del_job_{job['id']}", use_container_width=True):
                        store.delete_job(job["id"])
                        st.rerun()


def render_templates_tab(store: AutomationStore, templates: list[dict[str, Any]]) -> None:
    col_form, col_list = st.columns([1, 1.4])
    editing = st.session_state.get("editing_template")
    with col_form:
        st.subheader("Edit Template" if editing else "New Template")
        with st.form("template_form"):
            tpl_name = st.text_input("Template Name", value=editing["name"] if editing else "", placeholder="Welcome note")
            tpl_subject = st.text_input("Subject", value=editing["subject"] if editing else "", placeholder="Hello {{name}}")
            tpl_body = st.text_area("Message", value=editing["body"] if editing else "", height=160, placeholder="Write your reusable message...")
            save_clicked = st.form_submit_button("Save Template", type="primary", use_container_width=True)
        if editing and st.button("Cancel Edit", use_container_width=True):
            st.session_state.pop("editing_template", None)
            st.rerun()
        if save_clicked:
            try:
                store.save_template(
                    name=tpl_name,
                    subject=tpl_subject,
                    body=tpl_body,
                    template_id=editing["id"] if editing else None,
                )
                st.session_state.pop("editing_template", None)
                st.success("Template saved.")
                st.rerun()
            except Exception as exc:
                st.error(str(exc))

    with col_list:
        st.subheader("Saved Templates")
        if not templates:
            st.info("No saved templates yet.")
            return
        for tpl in templates:
            with st.container(border=True):
                st.markdown(f"**{tpl['name']}**")
                st.caption(tpl["subject"])
                b1, b2 = st.columns(2)
                if b1.button("Edit", key=f"edit_tpl_{tpl['id']}", use_container_width=True):
                    st.session_state["editing_template"] = tpl
                    st.rerun()
                if b2.button("Delete", key=f"del_tpl_{tpl['id']}", use_container_width=True):
                    store.delete_template(tpl["id"])
                    st.rerun()


def render_activity_tab(vault: EnvVault, store: AutomationStore, key: bytes) -> None:
    c1, c2, c3 = st.columns([2, 1.2, 1])
    search_query = c1.text_input("Search activity", placeholder="Search recipients or subjects", label_visibility="collapsed")
    status_choice = c2.selectbox(
        "Status",
        ["All", "Delivered", "Test", "Failed"],
        label_visibility="collapsed",
    )
    if c3.button("Clear History", use_container_width=True):
        store.clear_logs()
        st.rerun()

    status_map = {"All": "", "Delivered": "sent", "Test": "simulated", "Failed": "failed"}
    logs = store.list_logs(status=status_map[status_choice], query=search_query)
    if not logs:
        st.info("No email activity yet.")
        return

    for log in logs:
        with st.container(border=True):
            col_info, col_action = st.columns([4, 1])
            col_info.markdown(f"**{log['subject'] or '(No subject)'}** — `{format_status_label(log['status'])}`")
            col_info.caption(f"To: {log['recipients']} | {log['created_at']} | {log['detail']}")
            if log["status"] == "failed":
                if col_action.button("Retry", key=f"retry_log_{log['id']}", use_container_width=True):
                    full_entry = store.get_log(log["id"])
                    if not full_entry or not full_entry["body"]:
                        st.session_state["compose_to"] = log["recipients"]
                        st.session_state["compose_subject"] = log["subject"]
                        st.warning("Original body was not stored for this older entry. Switch to New Email to resend.")
                    else:
                        try:
                            cfg = vault.load_smtp_config(key)
                            res = send_email(
                                config=cfg,
                                to_addrs=parse_address_list(full_entry["recipients"]),
                                cc_addrs=parse_address_list(full_entry["cc"]),
                                bcc_addrs=parse_address_list(full_entry["bcc"]),
                                subject=full_entry["subject"],
                                body=full_entry["body"],
                            )
                            store.update_log_result(log["id"], res["status"], res["detail"])
                            st.success("Retry succeeded.")
                            st.rerun()
                        except (VaultError, SMTPEngineError, ValueError) as exc:
                            store.update_log_result(log["id"], "failed", str(exc))
                            st.error(str(exc))


def render_settings_tab(vault: EnvVault, key: bytes) -> None:
    status = vault.get_public_status(key)
    col_smtp, col_sec = st.columns([1.4, 1])

    with col_smtp:
        st.subheader("Email Account Setup")
        p1, p2, p3 = st.columns(3)
        if p1.button("Gmail Preset", use_container_width=True):
            st.session_state["preset_host"] = "smtp.gmail.com"
            st.session_state["preset_port"] = 587
            st.session_state["preset_mode"] = "STARTTLS"
        if p2.button("Outlook Preset", use_container_width=True):
            st.session_state["preset_host"] = "smtp-mail.outlook.com"
            st.session_state["preset_port"] = 587
            st.session_state["preset_mode"] = "STARTTLS"
        if p3.button("Yahoo Preset", use_container_width=True):
            st.session_state["preset_host"] = "smtp.mail.yahoo.com"
            st.session_state["preset_port"] = 465
            st.session_state["preset_mode"] = "SSL"

        host_val = st.session_state.get("preset_host", status["host"])
        port_val = int(st.session_state.get("preset_port", status["port"] or 587))
        mode_val = st.session_state.get("preset_mode", status["security_mode"] or "STARTTLS")
        modes = ["STARTTLS", "SSL", "PLAIN"]
        mode_idx = modes.index(mode_val) if mode_val in modes else 0

        with st.form("smtp_settings_form"):
            c1, c2, c3 = st.columns([2, 1, 1.2])
            host = c1.text_input("Mail Server", value=host_val, placeholder="smtp.gmail.com")
            port = int(c2.number_input("Port", min_value=1, max_value=65535, value=port_val))
            security_mode = c3.selectbox("Security", modes, index=mode_idx)
            u1, u2 = st.columns(2)
            user = u1.text_input("Email Address", value=status["user"], placeholder="ayoub@gmail.com")
            sender_name = u2.text_input("Your Name", value=status["sender_name"], placeholder="AYOUB")
            app_pw = st.text_input(
                "App Password (leave blank to keep saved password)",
                type="password",
                placeholder="16-character app password",
            )
            dry_run = st.toggle("Test Mode (practice without sending real emails)", value=status["dry_run"])
            save_clicked = st.form_submit_button("Save Settings", type="primary")

        if save_clicked:
            try:
                resolved_mode = "SSL" if port == 465 and security_mode == "STARTTLS" else ("STARTTLS" if port == 587 and security_mode == "SSL" else security_mode)
                vault.save_smtp_config(
                    key=key,
                    host=host,
                    port=port,
                    user=user,
                    app_password=app_pw if app_pw else None,
                    sender_name=sender_name,
                    security_mode=resolved_mode,
                    dry_run=dry_run,
                )
                for k in ("preset_host", "preset_port", "preset_mode"):
                    st.session_state.pop(k, None)
                st.success("Email settings saved securely.")
                st.rerun()
            except (VaultError, ValueError) as exc:
                st.error(str(exc))

        if st.button("Test Connection"):
            try:
                cfg = vault.load_smtp_config(key)
                res = test_smtp_connection(cfg)
                if res["simulated"]:
                    st.info("Test Mode is on. Turn off Test Mode and save to check your live connection.")
                else:
                    st.success(res["detail"])
            except (VaultError, SMTPEngineError) as exc:
                st.error(str(exc))

    with col_sec:
        st.subheader("Change Password")
        with st.form("rotate_form"):
            cur_pw = st.text_input("Current Password", type="password")
            new_pw = st.text_input("New Password", type="password")
            cfm_pw = st.text_input("Confirm New Password", type="password")
            rot_clicked = st.form_submit_button("Update Password", use_container_width=True)
        if rot_clicked:
            if new_pw != cfm_pw:
                st.error("New passwords do not match.")
            else:
                try:
                    new_key = vault.rotate_passphrase(cur_pw, new_pw)
                    set_session_key(new_key)
                    st.success("Password updated.")
                except VaultError as exc:
                    st.error(str(exc))


def main() -> None:
    st.set_page_config(page_title="MailVault — Email Dashboard", page_icon="✉️", layout="wide")
    vault, store, _ = get_services()
    key = get_session_key()

    if key is None:
        render_auth_gate(vault)
        return

    status = vault.get_public_status(key)
    counts = store.get_summary_counts()
    templates = store.list_templates()

    top_l, top_r = st.columns([4, 1])
    top_l.title("MailVault")
    if top_r.button("Sign Out", use_container_width=True):
        set_session_key(None)
        st.rerun()

    if status["dry_run"]:
        st.warning("Test Mode is ON — emails are simulated and not delivered to real recipients.")

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Emails Sent", counts["sent"])
    m2.metric("Test Sends", counts["simulated"])
    m3.metric("Scheduled", counts["active_jobs"])
    m4.metric("Failed", counts["failed"])

    tab_compose, tab_bulk, tab_jobs, tab_tpl, tab_act, tab_cfg = st.tabs(
        ["New Email", "Send to List", "Scheduled", "Templates", "Activity", "Settings"]
    )
    with tab_compose:
        render_compose_tab(vault, store, key, templates)
    with tab_bulk:
        render_bulk_tab(vault, store, key, templates)
    with tab_jobs:
        render_scheduled_tab(store)
    with tab_tpl:
        render_templates_tab(store, templates)
    with tab_act:
        render_activity_tab(vault, store, key)
    with tab_cfg:
        render_settings_tab(vault, key)


if __name__ == "__main__":
    main()
