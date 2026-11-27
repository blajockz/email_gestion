const state = {
    csrfToken: null,
    vault: null,
    templates: [],
    bulkPollTimer: null,
};

function escapeHtml(value) {
    return String(value ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

function formatLocalDate(isoString) {
    if (!isoString) return "-";
    const dt = new Date(isoString);
    if (Number.isNaN(dt.getTime())) return isoString;
    return dt.toLocaleString([], {
        year: "numeric",
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
    });
}

function showToast(message, variant = "primary") {
    const container = document.getElementById("toastContainer");
    const toastEl = document.createElement("div");
    toastEl.className = `toast align-items-center text-bg-${variant} border-0`;
    toastEl.setAttribute("role", "alert");
    toastEl.innerHTML = `
        <div class="d-flex">
            <div class="toast-body">${escapeHtml(message)}</div>
            <button type="button" class="btn-close btn-close-white me-2 m-auto" data-bs-dismiss="toast"></button>
        </div>
    `;
    container.appendChild(toastEl);
    const toast = new bootstrap.Toast(toastEl, { delay: 4000 });
    toastEl.addEventListener("hidden.bs.toast", () => toastEl.remove());
    toast.show();
}

function showAuthError(message) {
    const el = document.getElementById("authAlert");
    if (!message) {
        el.classList.add("d-none");
        el.textContent = "";
        return;
    }
    el.textContent = message;
    el.classList.remove("d-none");
}

async function apiRequest(url, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const headers = new Headers(options.headers || {});
    if (method !== "GET" && state.csrfToken) {
        headers.set("X-CSRF-Token", state.csrfToken);
    }
    if (options.body && !(options.body instanceof FormData) && !headers.has("Content-Type")) {
        headers.set("Content-Type", "application/json");
    }
    const response = await fetch(url, {
        ...options,
        method,
        headers,
        credentials: "same-origin",
    });
    const data = await response.json().catch(() => ({}));
    if (response.status === 401 && url !== "/api/auth/login") {
        lockUiState();
        throw new Error("Your session ended. Please sign in again.");
    }
    if (!response.ok) {
        throw new Error(data.error || `Something went wrong (${response.status})`);
    }
    return data;
}

function lockUiState() {
    state.csrfToken = null;
    stopBulkPolling();
    document.getElementById("dashboardShell").classList.add("d-none");
    document.getElementById("authGate").classList.remove("d-none");
    checkAuthStatus();
}

function showDashboard() {
    document.getElementById("authGate").classList.add("d-none");
    document.getElementById("dashboardShell").classList.remove("d-none");
    setDefaultJobRunTime();
    refreshAll();
}

function setDefaultJobRunTime() {
    const input = document.getElementById("jobRunAt");
    if (!input.value) {
        const dt = new Date(Date.now() + 5 * 60000);
        const pad = (n) => String(n).padStart(2, "0");
        input.value = `${dt.getFullYear()}-${pad(dt.getMonth() + 1)}-${pad(dt.getDate())}T${pad(dt.getHours())}:${pad(dt.getMinutes())}`;
    }
}

async function checkAuthStatus() {
    showAuthError("");
    try {
        const data = await apiRequest("/api/auth/status");
        state.vault = data.vault;
        if (data.authenticated) {
            state.csrfToken = data.csrf_token;
            showDashboard();
            return;
        }
        document.getElementById("dashboardShell").classList.add("d-none");
        document.getElementById("authGate").classList.remove("d-none");
        const loginForm = document.getElementById("loginForm");
        const setupForm = document.getElementById("setupForm");
        if (data.initialized) {
            loginForm.classList.remove("d-none");
            setupForm.classList.add("d-none");
            document.getElementById("authSubtitle").textContent = "Sign in to manage and send your emails";
        } else {
            setupForm.classList.remove("d-none");
            loginForm.classList.add("d-none");
            document.getElementById("authSubtitle").textContent = "Create your account password to get started";
        }
    } catch (err) {
        showAuthError(err.message);
    }
}

function applyVaultMetadata(vault) {
    if (!vault) return;
    state.vault = vault;

    const dryRunBadge = document.getElementById("navDryRunBadge");
    dryRunBadge.classList.toggle("d-none", !vault.dry_run);

    const userBadge = document.getElementById("navSmtpUserBadge");
    if (vault.masked_user) {
        userBadge.textContent = vault.masked_user;
        userBadge.classList.remove("d-none");
    } else {
        userBadge.classList.add("d-none");
    }

    document.getElementById("composeSmtpStatus").textContent = vault.smtp_configured ? "Connected" : "Not connected";
    document.getElementById("composeSmtpHost").textContent = vault.host ? `${vault.host}:${vault.port}` : "-";
    document.getElementById("composeSmtpSender").textContent = vault.user || "-";
    document.getElementById("composeDryRunStatus").textContent = vault.dry_run ? "Test Mode" : "Live";

    document.getElementById("smtpHost").value = vault.host || "";
    document.getElementById("smtpPort").value = vault.port || 587;
    document.getElementById("smtpSecurityMode").value = vault.security_mode || "STARTTLS";
    document.getElementById("smtpUser").value = vault.user || "";
    document.getElementById("smtpSenderName").value = vault.sender_name || "";
    document.getElementById("smtpDryRun").checked = Boolean(vault.dry_run);
    document.getElementById("appPasswordSavedBadge").classList.toggle("d-none", !vault.app_password_stored);
}

function renderCampaignStatus(campaign) {
    if (!campaign) return;
    const total = campaign.total || 0;
    const processed = campaign.processed || 0;
    const pct = total > 0 ? Math.round((processed / total) * 100) : 0;

    document.getElementById("bulkStatusLabel").textContent = campaign.running
        ? "Sending emails..."
        : (total > 0 ? "Finished" : "Ready");
    document.getElementById("bulkProgressText").textContent = `${processed} / ${total}`;
    const bar = document.getElementById("bulkProgressBar");
    bar.style.width = `${pct}%`;
    bar.classList.toggle("progress-bar-animated", Boolean(campaign.running));
    document.getElementById("bulkTotalCount").textContent = String(total);
    document.getElementById("bulkSuccessCount").textContent = String(campaign.succeeded || 0);
    document.getElementById("bulkFailCount").textContent = String(campaign.failed || 0);

    const errBox = document.getElementById("bulkLastError");
    if (campaign.last_error) {
        errBox.textContent = `Last issue: ${campaign.last_error}`;
        errBox.classList.remove("d-none");
    } else {
        errBox.classList.add("d-none");
    }

    if (campaign.running && !state.bulkPollTimer) {
        startBulkPolling();
    } else if (!campaign.running && state.bulkPollTimer) {
        stopBulkPolling();
        loadSummary();
        loadHistory();
    }
}

function startBulkPolling() {
    if (state.bulkPollTimer) return;
    state.bulkPollTimer = setInterval(async () => {
        try {
            const data = await apiRequest("/api/emails/bulk/status");
            renderCampaignStatus(data.campaign);
        } catch {
            stopBulkPolling();
        }
    }, 1500);
}

function stopBulkPolling() {
    if (state.bulkPollTimer) {
        clearInterval(state.bulkPollTimer);
        state.bulkPollTimer = null;
    }
}

async function loadSummary() {
    const data = await apiRequest("/api/dashboard/summary");
    document.getElementById("statSent").textContent = String(data.counts.sent);
    document.getElementById("statSimulated").textContent = String(data.counts.simulated);
    document.getElementById("statJobs").textContent = String(data.counts.active_jobs);
    document.getElementById("statFailed").textContent = String(data.counts.failed);
    applyVaultMetadata(data.vault);
    renderCampaignStatus(data.campaign);
}

async function loadTemplates() {
    const data = await apiRequest("/api/templates");
    state.templates = data.templates || [];

    const selects = [
        document.getElementById("composeTemplateSelect"),
        document.getElementById("bulkTemplateSelect"),
    ];
    for (const select of selects) {
        select.innerHTML = `<option value="">None</option>`;
        for (const tpl of state.templates) {
            const opt = document.createElement("option");
            opt.value = String(tpl.id);
            opt.textContent = tpl.name;
            select.appendChild(opt);
        }
    }

    const container = document.getElementById("templatesList");
    if (state.templates.length === 0) {
        container.innerHTML = `<div class="col-12 text-muted small">No saved templates yet.</div>`;
        return;
    }
    container.innerHTML = state.templates
        .map(
            (tpl) => `
            <div class="col-md-6">
                <div class="card template-card h-100 border">
                    <div class="card-body d-flex flex-column">
                        <div class="d-flex justify-content-between align-items-start mb-1">
                            <h6 class="fw-bold mb-0">${escapeHtml(tpl.name)}</h6>
                        </div>
                        <div class="small text-muted mb-2 text-truncate">${escapeHtml(tpl.subject)}</div>
                        <div class="mt-auto d-flex flex-wrap gap-1 pt-2 border-top">
                            <button class="btn btn-outline-primary btn-sm tpl-use-compose" data-id="${tpl.id}">New Email</button>
                            <button class="btn btn-outline-success btn-sm tpl-use-bulk" data-id="${tpl.id}">Send to List</button>
                            <button class="btn btn-outline-secondary btn-sm tpl-edit" data-id="${tpl.id}">Edit</button>
                            <button class="btn btn-outline-danger btn-sm tpl-delete ms-auto" data-id="${tpl.id}">
                                <i class="bi bi-trash"></i>
                            </button>
                        </div>
                    </div>
                </div>
            </div>
        `
        )
        .join("");
}

function formatRepeatLabel(minutes) {
    if (!minutes) return "Once";
    if (minutes % 10080 === 0) return `Every ${minutes / 10080}w`;
    if (minutes % 1440 === 0) return `Every ${minutes / 1440}d`;
    if (minutes % 60 === 0) return `Every ${minutes / 60}h`;
    return `Every ${minutes}m`;
}

function formatModeLabel(mode) {
    const map = {
        single: "Single",
        bulk: "List",
        scheduled: "Scheduled",
    };
    return map[mode] || mode;
}

function statusBadge(status) {
    const labels = {
        sent: "Sent",
        active: "Active",
        simulated: "Test",
        completed: "Done",
        paused: "Paused",
        failed: "Failed",
    };
    const classes = {
        sent: "text-bg-success",
        active: "text-bg-primary",
        simulated: "text-bg-info",
        completed: "text-bg-success",
        paused: "text-bg-warning",
        failed: "text-bg-danger",
    };
    const cls = classes[status] || "text-bg-secondary";
    const label = labels[status] || status;
    return `<span class="badge ${cls}">${escapeHtml(label)}</span>`;
}

async function loadJobs() {
    const data = await apiRequest("/api/jobs");
    const jobs = data.jobs || [];
    const tbody = document.getElementById("jobsTableBody");
    if (jobs.length === 0) {
        tbody.innerHTML = `<tr><td colspan="5" class="text-center text-muted py-4">No scheduled emails yet.</td></tr>`;
        return;
    }
    tbody.innerHTML = jobs
        .map(
            (job) => `
            <tr>
                <td>
                    <div class="fw-semibold">${escapeHtml(job.name)}</div>
                    <div class="text-muted text-truncate">${escapeHtml(job.recipients)}</div>
                </td>
                <td class="text-nowrap">${escapeHtml(formatLocalDate(job.run_at))}</td>
                <td>${escapeHtml(formatRepeatLabel(job.interval_minutes))}</td>
                <td>
                    ${statusBadge(job.status)}
                    ${job.last_result ? `<div class="text-muted mt-1 small">${escapeHtml(job.last_result)}</div>` : ""}
                </td>
                <td class="text-end text-nowrap">
                    ${
                        job.status === "active" || job.status === "paused"
                            ? `<button class="btn btn-outline-secondary btn-sm job-toggle me-1" data-id="${job.id}" title="Pause or resume">
                                   <i class="bi ${job.status === "active" ? "bi-pause-fill" : "bi-play-fill"}"></i>
                               </button>`
                            : ""
                    }
                    <button class="btn btn-outline-danger btn-sm job-delete" data-id="${job.id}" title="Delete">
                        <i class="bi bi-trash"></i>
                    </button>
                </td>
            </tr>
        `
        )
        .join("");
}

async function loadHistory() {
    const status = document.getElementById("historyStatusFilter").value;
    const query = document.getElementById("historySearch").value.trim();
    const params = new URLSearchParams();
    if (status) params.set("status", status);
    if (query) params.set("q", query);
    const data = await apiRequest(`/api/emails/history?${params.toString()}`);
    const logs = data.logs || [];
    const tbody = document.getElementById("historyTableBody");
    if (logs.length === 0) {
        tbody.innerHTML = `<tr><td colspan="6" class="text-center text-muted py-4">No email activity yet.</td></tr>`;
        return;
    }
    tbody.innerHTML = logs
        .map(
            (log) => `
            <tr>
                <td class="text-nowrap">${escapeHtml(formatLocalDate(log.created_at))}</td>
                <td><span class="badge text-bg-light border">${escapeHtml(formatModeLabel(log.mode))}</span></td>
                <td class="text-break">${escapeHtml(log.recipients)}</td>
                <td>${escapeHtml(log.subject)}</td>
                <td>${statusBadge(log.status)}</td>
                <td class="text-muted">${escapeHtml(log.detail)}</td>
            </tr>
        `
        )
        .join("");
}

async function refreshAll() {
    try {
        await Promise.all([loadSummary(), loadTemplates(), loadJobs(), loadHistory()]);
    } catch (err) {
        showToast(err.message, "danger");
    }
}

function bindEvents() {
    document.querySelectorAll(".toggle-pw-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
            const target = document.getElementById(btn.dataset.target);
            const icon = btn.querySelector("i");
            const isHidden = target.type === "password";
            target.type = isHidden ? "text" : "password";
            icon.className = isHidden ? "bi bi-eye-slash" : "bi bi-eye";
        });
    });

    document.getElementById("setupIncludeSmtp").addEventListener("change", (e) => {
        document.getElementById("setupSmtpFields").classList.toggle("d-none", !e.target.checked);
    });

    document.getElementById("setupForm").addEventListener("submit", async (e) => {
        e.preventDefault();
        showAuthError("");
        const btn = document.getElementById("setupBtn");
        btn.disabled = true;
        try {
            const includeSmtp = document.getElementById("setupIncludeSmtp").checked;
            const payload = {
                passphrase: document.getElementById("setupPassphrase").value,
                confirm_passphrase: document.getElementById("setupConfirmPassphrase").value,
            };
            if (includeSmtp) {
                payload.smtp = {
                    host: document.getElementById("setupSmtpHost").value.trim(),
                    port: Number(document.getElementById("setupSmtpPort").value || 587),
                    user: document.getElementById("setupSmtpUser").value.trim(),
                    app_password: document.getElementById("setupSmtpPassword").value,
                    security_mode: "STARTTLS",
                    dry_run: document.getElementById("setupDryRun").checked,
                };
            }
            const data = await apiRequest("/api/auth/setup", {
                method: "POST",
                body: JSON.stringify(payload),
            });
            state.csrfToken = data.csrf_token;
            document.getElementById("setupForm").reset();
            showToast("Account created! Welcome to MailVault.", "success");
            showDashboard();
        } catch (err) {
            showAuthError(err.message);
        } finally {
            btn.disabled = false;
        }
    });

    document.getElementById("loginForm").addEventListener("submit", async (e) => {
        e.preventDefault();
        showAuthError("");
        const btn = document.getElementById("loginBtn");
        btn.disabled = true;
        try {
            const data = await apiRequest("/api/auth/login", {
                method: "POST",
                body: JSON.stringify({
                    passphrase: document.getElementById("loginPassphrase").value,
                }),
            });
            state.csrfToken = data.csrf_token;
            document.getElementById("loginPassphrase").value = "";
            showToast("Welcome back!", "success");
            showDashboard();
        } catch (err) {
            showAuthError(err.message);
        } finally {
            btn.disabled = false;
        }
    });

    document.getElementById("logoutBtn").addEventListener("click", async () => {
        try {
            await apiRequest("/api/auth/logout", { method: "POST" });
        } catch {
        }
        lockUiState();
        showToast("You have been signed out.", "secondary");
    });

    document.getElementById("goToSettingsBtn").addEventListener("click", () => {
        const trigger = document.getElementById("tab-settings");
        new bootstrap.Tab(trigger).show();
    });

    document.getElementById("composeTemplateSelect").addEventListener("change", (e) => {
        const tpl = state.templates.find((t) => String(t.id) === e.target.value);
        if (!tpl) return;
        document.getElementById("composeSubject").value = tpl.subject;
        document.getElementById("composeBody").value = tpl.body;
    });

    document.getElementById("bulkTemplateSelect").addEventListener("change", (e) => {
        const tpl = state.templates.find((t) => String(t.id) === e.target.value);
        if (!tpl) return;
        document.getElementById("bulkSubject").value = tpl.subject;
        document.getElementById("bulkBody").value = tpl.body;
    });

    document.getElementById("composeForm").addEventListener("submit", async (e) => {
        e.preventDefault();
        const btn = document.getElementById("composeSendBtn");
        btn.disabled = true;
        try {
            const formData = new FormData();
            formData.append("to", document.getElementById("composeTo").value);
            formData.append("cc", document.getElementById("composeCc").value);
            formData.append("bcc", document.getElementById("composeBcc").value);
            formData.append("subject", document.getElementById("composeSubject").value);
            formData.append("body", document.getElementById("composeBody").value);
            const fileInput = document.getElementById("composeAttachments");
            for (const file of fileInput.files) {
                formData.append("attachments", file);
            }
            const data = await apiRequest("/api/emails/send", {
                method: "POST",
                body: formData,
            });
            showToast(
                data.status === "simulated" ? "Test email completed (Test Mode is on)." : "Email sent successfully!",
                data.status === "simulated" ? "info" : "success"
            );
            document.getElementById("composeForm").reset();
            await Promise.all([loadSummary(), loadHistory()]);
        } catch (err) {
            showToast(err.message, "danger");
            loadHistory();
        } finally {
            btn.disabled = false;
        }
    });

    document.getElementById("bulkForm").addEventListener("submit", async (e) => {
        e.preventDefault();
        const btn = document.getElementById("bulkStartBtn");
        btn.disabled = true;
        try {
            const data = await apiRequest("/api/emails/bulk", {
                method: "POST",
                body: JSON.stringify({
                    recipients: document.getElementById("bulkRecipients").value,
                    subject: document.getElementById("bulkSubject").value,
                    body: document.getElementById("bulkBody").value,
                    delay_seconds: Number(document.getElementById("bulkDelay").value || 1.5),
                }),
            });
            showToast("Sending emails to your list...", "primary");
            renderCampaignStatus(data.campaign);
        } catch (err) {
            showToast(err.message, "danger");
        } finally {
            btn.disabled = false;
        }
    });

    document.getElementById("jobForm").addEventListener("submit", async (e) => {
        e.preventDefault();
        try {
            const localDt = new Date(document.getElementById("jobRunAt").value);
            if (Number.isNaN(localDt.getTime())) {
                throw new Error("Please choose a valid date and time.");
            }
            await apiRequest("/api/jobs", {
                method: "POST",
                body: JSON.stringify({
                    name: document.getElementById("jobName").value,
                    recipients: document.getElementById("jobRecipients").value,
                    subject: document.getElementById("jobSubject").value,
                    body: document.getElementById("jobBody").value,
                    run_at: localDt.toISOString(),
                    interval_minutes: Number(document.getElementById("jobInterval").value || 0),
                }),
            });
            showToast("Email scheduled.", "success");
            document.getElementById("jobForm").reset();
            setDefaultJobRunTime();
            await Promise.all([loadJobs(), loadSummary()]);
        } catch (err) {
            showToast(err.message, "danger");
        }
    });

    document.getElementById("refreshJobsBtn").addEventListener("click", () => {
        loadJobs();
        loadSummary();
    });

    document.getElementById("jobsTableBody").addEventListener("click", async (e) => {
        const toggleBtn = e.target.closest(".job-toggle");
        const deleteBtn = e.target.closest(".job-delete");
        if (toggleBtn) {
            try {
                const res = await apiRequest(`/api/jobs/${toggleBtn.dataset.id}/toggle`, { method: "POST" });
                showToast(res.status === "paused" ? "Scheduled email paused." : "Scheduled email resumed.", "info");
                await Promise.all([loadJobs(), loadSummary()]);
            } catch (err) {
                showToast(err.message, "danger");
            }
        } else if (deleteBtn) {
            try {
                await apiRequest(`/api/jobs/${deleteBtn.dataset.id}`, { method: "DELETE" });
                showToast("Scheduled email deleted.", "secondary");
                await Promise.all([loadJobs(), loadSummary()]);
            } catch (err) {
                showToast(err.message, "danger");
            }
        }
    });

    document.getElementById("templateForm").addEventListener("submit", async (e) => {
        e.preventDefault();
        try {
            const idVal = document.getElementById("templateId").value;
            await apiRequest("/api/templates", {
                method: "POST",
                body: JSON.stringify({
                    id: idVal ? Number(idVal) : null,
                    name: document.getElementById("templateName").value,
                    subject: document.getElementById("templateSubject").value,
                    body: document.getElementById("templateBody").value,
                }),
            });
            showToast("Template saved.", "success");
            resetTemplateForm();
            await loadTemplates();
        } catch (err) {
            showToast(err.message, "danger");
        }
    });

    document.getElementById("templateCancelBtn").addEventListener("click", resetTemplateForm);

    document.getElementById("templatesList").addEventListener("click", async (e) => {
        const btn = e.target.closest("button[data-id]");
        if (!btn) return;
        const tpl = state.templates.find((t) => String(t.id) === btn.dataset.id);
        if (!tpl) return;

        if (btn.classList.contains("tpl-use-compose")) {
            document.getElementById("composeSubject").value = tpl.subject;
            document.getElementById("composeBody").value = tpl.body;
            new bootstrap.Tab(document.getElementById("tab-compose")).show();
            showToast(`Loaded "${tpl.name}".`, "info");
        } else if (btn.classList.contains("tpl-use-bulk")) {
            document.getElementById("bulkSubject").value = tpl.subject;
            document.getElementById("bulkBody").value = tpl.body;
            new bootstrap.Tab(document.getElementById("tab-bulk")).show();
            showToast(`Loaded "${tpl.name}".`, "info");
        } else if (btn.classList.contains("tpl-edit")) {
            document.getElementById("templateId").value = String(tpl.id);
            document.getElementById("templateName").value = tpl.name;
            document.getElementById("templateSubject").value = tpl.subject;
            document.getElementById("templateBody").value = tpl.body;
            document.getElementById("templateFormTitle").textContent = `Edit Template: ${tpl.name}`;
        } else if (btn.classList.contains("tpl-delete")) {
            try {
                await apiRequest(`/api/templates/${tpl.id}`, { method: "DELETE" });
                showToast("Template deleted.", "secondary");
                await loadTemplates();
            } catch (err) {
                showToast(err.message, "danger");
            }
        }
    });

    document.getElementById("historySearch").addEventListener("input", () => loadHistory());
    document.getElementById("historyStatusFilter").addEventListener("change", () => loadHistory());
    document.getElementById("refreshHistoryBtn").addEventListener("click", () => loadHistory());
    document.getElementById("clearHistoryBtn").addEventListener("click", async () => {
        try {
            await apiRequest("/api/emails/history", { method: "DELETE" });
            showToast("Activity history cleared.", "secondary");
            await Promise.all([loadHistory(), loadSummary()]);
        } catch (err) {
            showToast(err.message, "danger");
        }
    });

    document.querySelectorAll(".smtp-preset-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
            document.getElementById("smtpHost").value = btn.dataset.host;
            document.getElementById("smtpPort").value = btn.dataset.port;
            document.getElementById("smtpSecurityMode").value = btn.dataset.mode;
            showToast(`Filled in ${btn.textContent} settings.`, "info");
        });
    });

    document.getElementById("smtpSettingsForm").addEventListener("submit", async (e) => {
        e.preventDefault();
        const btn = document.getElementById("saveSmtpBtn");
        btn.disabled = true;
        try {
            const appPw = document.getElementById("smtpAppPassword").value;
            const payload = {
                host: document.getElementById("smtpHost").value.trim(),
                port: Number(document.getElementById("smtpPort").value),
                security_mode: document.getElementById("smtpSecurityMode").value,
                user: document.getElementById("smtpUser").value.trim(),
                sender_name: document.getElementById("smtpSenderName").value.trim(),
                dry_run: document.getElementById("smtpDryRun").checked,
            };
            if (appPw !== "") {
                payload.app_password = appPw;
            }
            const data = await apiRequest("/api/settings/smtp", {
                method: "PUT",
                body: JSON.stringify(payload),
            });
            document.getElementById("smtpAppPassword").value = "";
            applyVaultMetadata(data.vault);
            showToast("Email settings saved.", "success");
        } catch (err) {
            showToast(err.message, "danger");
        } finally {
            btn.disabled = false;
        }
    });

    document.getElementById("testSmtpBtn").addEventListener("click", async () => {
        const btn = document.getElementById("testSmtpBtn");
        const box = document.getElementById("smtpTestResult");
        btn.disabled = true;
        box.classList.add("d-none");
        try {
            const data = await apiRequest("/api/settings/smtp/test", { method: "POST" });
            box.className = "alert alert-success mt-3 small";
            box.textContent = data.simulated
                ? "Test Mode is on. Turn off Test Mode to check your real email connection."
                : "Connection successful! Your email account is ready to send.";
        } catch (err) {
            box.className = "alert alert-danger mt-3 small";
            box.textContent = err.message;
        } finally {
            box.classList.remove("d-none");
            btn.disabled = false;
        }
    });

    document.getElementById("rotateForm").addEventListener("submit", async (e) => {
        e.preventDefault();
        try {
            const data = await apiRequest("/api/auth/rotate", {
                method: "POST",
                body: JSON.stringify({
                    current_passphrase: document.getElementById("rotateCurrent").value,
                    new_passphrase: document.getElementById("rotateNew").value,
                    confirm_passphrase: document.getElementById("rotateConfirm").value,
                }),
            });
            document.getElementById("rotateForm").reset();
            applyVaultMetadata(data.vault);
            showToast("Password updated.", "success");
        } catch (err) {
            showToast(err.message, "danger");
        }
    });
}

function resetTemplateForm() {
    document.getElementById("templateForm").reset();
    document.getElementById("templateId").value = "";
    document.getElementById("templateFormTitle").textContent = "New Template";
}

document.addEventListener("DOMContentLoaded", () => {
    bindEvents();
    checkAuthStatus();
});
