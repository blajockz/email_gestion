const MAX_ATTACHMENT_BYTES = 12 * 1024 * 1024;
const EMAIL_RE = /^[^\s@,;<>"]+@[^\s@,;<>"]+\.[^\s@,;<>"]{2,}$/;
const SAMPLE_RECIPIENT = { email: "ayoub@example.com", name: "AYOUB" };

const VIEWS = {
    compose: { title: "New email", subtitle: "Write and send a message to one or more people." },
    bulk: { title: "Send to a list", subtitle: "Send a personalized email to many recipients at once." },
    scheduled: { title: "Scheduled", subtitle: "Plan emails to go out later or on a repeating schedule." },
    templates: { title: "Templates", subtitle: "Reusable subjects and messages you can drop into any email." },
    activity: { title: "Activity", subtitle: "Every email AYBMail has delivered, simulated or failed to send." },
    settings: { title: "Settings", subtitle: "Manage your email account, sending mode and password." },
};

const PROVIDER_HINTS = {
    gmail: "Gmail needs 2-Step Verification and a 16-character App Password from Google Account › Security › App passwords.",
    outlook: "Use an app password from your Microsoft account security settings if two-step verification is on.",
    yahoo: "Create an app password in Yahoo Account Security › Generate app password.",
    custom: "Use the SMTP details from your email provider. An app-specific password is recommended.",
};

const STATUS_META = {
    sent: ["Delivered", "success"],
    simulated: ["Test", "info"],
    failed: ["Failed", "danger"],
    active: ["Active", "primary"],
    paused: ["Paused", "warning"],
    completed: ["Completed", "neutral"],
};

const MODE_META = {
    single: ["Single", "bi-person"],
    bulk: ["List", "bi-people"],
    scheduled: ["Scheduled", "bi-calendar-event"],
};

const TOAST_META = {
    success: ["bi-check-lg", "tone-success"],
    danger: ["bi-exclamation-lg", "tone-danger"],
    warning: ["bi-exclamation-triangle", "tone-warning"],
    info: ["bi-info-lg", "tone-info"],
    primary: ["bi-send", "tone-primary"],
    secondary: ["bi-check-lg", "tone-neutral"],
};

const state = {
    csrfToken: null,
    authenticated: false,
    vault: null,
    counts: null,
    templates: [],
    jobs: [],
    attachments: [],
    bulkPollTimer: null,
    campaignRunning: false,
    historyStatus: "",
    historyRequestId: 0,
    currentView: "compose",
    settingsDirty: false,
    editingTemplateId: null,
    lastVarTarget: null,
};

const $ = (id) => document.getElementById(id);

function escapeHtml(value) {
    return String(value ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

function debounce(fn, wait) {
    let timer = null;
    return (...args) => {
        clearTimeout(timer);
        timer = setTimeout(() => fn(...args), wait);
    };
}

function plural(count, singular, pluralForm) {
    return `${count} ${count === 1 ? singular : pluralForm || `${singular}s`}`;
}

function formatLocalDate(isoString) {
    if (!isoString) return "—";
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

function formatRelative(isoString) {
    if (!isoString) return "";
    const dt = new Date(isoString);
    if (Number.isNaN(dt.getTime())) return "";
    const diff = dt.getTime() - Date.now();
    const abs = Math.abs(diff);
    if (abs < 45000) return diff >= 0 ? "in a moment" : "just now";
    const units = [
        ["year", 31536000000],
        ["month", 2592000000],
        ["week", 604800000],
        ["day", 86400000],
        ["hour", 3600000],
        ["minute", 60000],
    ];
    const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });
    for (const [unit, ms] of units) {
        if (abs >= ms || unit === "minute") {
            return rtf.format(Math.round(diff / ms), unit);
        }
    }
    return "";
}

function formatBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(bytes < 10240 ? 1 : 0)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function formatDuration(seconds) {
    if (seconds < 60) return `${Math.max(1, Math.round(seconds))} sec`;
    const minutes = Math.round(seconds / 60);
    if (minutes < 60) return `${minutes} min`;
    const hours = Math.floor(minutes / 60);
    const rest = minutes % 60;
    return rest ? `${hours} h ${rest} min` : `${hours} h`;
}

function toLocalInputValue(date) {
    const pad = (n) => String(n).padStart(2, "0");
    return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function splitAddresses(raw) {
    return String(raw || "")
        .split(/[,;\n]+/)
        .map((item) => item.trim())
        .filter(Boolean);
}

function emptyStateHtml({ icon, title, text, actionHtml = "" }) {
    return `
        <div class="empty-state">
            <div class="empty-icon"><i class="bi ${icon}"></i></div>
            <h3 class="empty-title">${escapeHtml(title)}</h3>
            <p class="empty-text">${escapeHtml(text)}</p>
            ${actionHtml}
        </div>
    `;
}

function loadingRowHtml(colspan) {
    return `<tr><td colspan="${colspan}" class="empty-cell"><div class="loading-row"><span class="spinner-border spinner-border-sm" aria-hidden="true"></span>Loading…</div></td></tr>`;
}

function statusBadge(status) {
    const [label, tone] = STATUS_META[status] || [status, "neutral"];
    return `<span class="status-badge has-dot tone-${tone}">${escapeHtml(label)}</span>`;
}

function setBadge(el, text, tone) {
    el.className = el.className
        .split(" ")
        .filter((c) => c && !c.startsWith("tone-") && c !== "has-dot")
        .join(" ");
    el.classList.add(`tone-${tone}`, "has-dot");
    el.textContent = text;
}

function showToast(message, variant = "info") {
    const [icon, tone] = TOAST_META[variant] || TOAST_META.info;
    const toastEl = document.createElement("div");
    toastEl.className = "toast mv-toast";
    toastEl.setAttribute("role", variant === "danger" ? "alert" : "status");
    toastEl.innerHTML = `
        <div class="mv-toast-inner">
            <span class="mv-toast-icon ${tone}"><i class="bi ${icon}"></i></span>
            <div class="mv-toast-text">${escapeHtml(message)}</div>
            <button type="button" class="btn-close" data-bs-dismiss="toast" aria-label="Close"></button>
        </div>
    `;
    $("toastContainer").appendChild(toastEl);
    const toast = new bootstrap.Toast(toastEl, { delay: variant === "danger" ? 6500 : 4000 });
    toastEl.addEventListener("hidden.bs.toast", () => toastEl.remove());
    toast.show();
}

function confirmAction({ title, message, confirmLabel = "Confirm", variant = "danger", icon = "bi-exclamation-triangle" }) {
    return new Promise((resolve) => {
        const modalEl = $("confirmModal");
        const okBtn = $("confirmOkBtn");
        const iconEl = $("confirmIcon");
        $("confirmTitle").textContent = title;
        $("confirmMessage").textContent = message;
        okBtn.textContent = confirmLabel;
        okBtn.className = `btn btn-${variant}`;
        iconEl.className = `confirm-icon tone-${variant}`;
        iconEl.innerHTML = `<i class="bi ${icon}"></i>`;

        const modal = bootstrap.Modal.getOrCreateInstance(modalEl);
        let confirmed = false;
        const onOk = () => {
            confirmed = true;
            modal.hide();
        };
        const onShown = () => okBtn.focus();
        const onHidden = () => {
            okBtn.removeEventListener("click", onOk);
            modalEl.removeEventListener("shown.bs.modal", onShown);
            modalEl.removeEventListener("hidden.bs.modal", onHidden);
            resolve(confirmed);
        };
        okBtn.addEventListener("click", onOk);
        modalEl.addEventListener("shown.bs.modal", onShown);
        modalEl.addEventListener("hidden.bs.modal", onHidden);
        modal.show();
    });
}

function setLoading(btn, loading, text) {
    if (!btn) return;
    if (loading) {
        if (!btn.dataset.originalHtml) btn.dataset.originalHtml = btn.innerHTML;
        btn.disabled = true;
        btn.setAttribute("aria-busy", "true");
        btn.innerHTML = `<span class="spinner-border" aria-hidden="true"></span><span>${escapeHtml(text || "Working…")}</span>`;
        return;
    }
    if (btn.dataset.originalHtml) {
        btn.innerHTML = btn.dataset.originalHtml;
        delete btn.dataset.originalHtml;
    }
    btn.disabled = false;
    btn.removeAttribute("aria-busy");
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
    let response;
    try {
        response = await fetch(url, { ...options, method, headers, credentials: "same-origin" });
    } catch {
        throw new Error("Can't reach AYBMail. Check that the server is running.");
    }
    const data = await response.json().catch(() => ({}));
    if (response.status === 401 && url !== "/api/auth/login") {
        if (state.authenticated) lockUiState();
        throw new Error("Your session ended. Please sign in again.");
    }
    if (response.status === 413) {
        throw new Error("Attachments are too large. Keep the total under 12 MB.");
    }
    if (!response.ok) {
        throw new Error(data.error || `Something went wrong (${response.status}).`);
    }
    return data;
}

function quiet(promise) {
    return Promise.resolve(promise).catch(() => {});
}

function applyThemeIcons() {
    const dark = document.documentElement.getAttribute("data-bs-theme") === "dark";
    const label = dark ? "Switch to light mode" : "Switch to dark mode";
    document.querySelectorAll(".theme-toggle").forEach((btn) => {
        btn.querySelector("i").className = dark ? "bi bi-sun" : "bi bi-moon-stars";
        btn.setAttribute("aria-label", label);
        btn.title = label;
    });
}

function toggleTheme() {
    const next = document.documentElement.getAttribute("data-bs-theme") === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-bs-theme", next);
    try {
        localStorage.setItem("mv-theme", next);
    } catch {
        return applyThemeIcons();
    }
    applyThemeIcons();
}

function showScreen(name) {
    $("bootLoader").classList.add("is-hidden");
    $("authGate").classList.toggle("d-none", name !== "auth");
    $("dashboardShell").classList.toggle("d-none", name !== "app");
}

function showAuthError(message) {
    const el = $("authAlert");
    if (!message) {
        el.classList.add("d-none");
        el.innerHTML = "";
        return;
    }
    el.innerHTML = `<i class="bi bi-exclamation-circle"></i><span>${escapeHtml(message)}</span>`;
    el.classList.remove("d-none");
}

function lockUiState() {
    state.csrfToken = null;
    state.authenticated = false;
    state.settingsDirty = false;
    stopBulkPolling();
    const modal = bootstrap.Modal.getInstance($("confirmModal"));
    if (modal) modal.hide();
    showScreen("auth");
    checkAuthStatus();
}

function showDashboard() {
    state.authenticated = true;
    showScreen("app");
    setDefaultJobRunTime();
    showView(viewFromHash());
    refreshAll();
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
        showScreen("auth");
        const initialized = Boolean(data.initialized);
        $("loginForm").classList.toggle("d-none", !initialized);
        $("setupForm").classList.toggle("d-none", initialized);
        $("authSubtitle").textContent = initialized
            ? "Welcome back. Sign in to manage your emails."
            : "Create a password to protect your dashboard.";
        (initialized ? $("loginPassphrase") : $("setupPassphrase")).focus();
    } catch (err) {
        showScreen("auth");
        showAuthError(err.message);
    }
}

function viewFromHash() {
    const name = window.location.hash.replace("#", "");
    return VIEWS[name] ? name : "compose";
}

function showView(name) {
    if (!VIEWS[name]) name = "compose";
    state.currentView = name;
    document.querySelectorAll(".view").forEach((view) => {
        view.classList.toggle("is-active", view.dataset.view === name);
    });
    document.querySelectorAll(".nav-item-link").forEach((link) => {
        const active = link.dataset.view === name;
        link.classList.toggle("active", active);
        if (active) link.setAttribute("aria-current", "page");
        else link.removeAttribute("aria-current");
    });
    $("pageTitle").textContent = VIEWS[name].title;
    $("pageSubtitle").textContent = VIEWS[name].subtitle;
    document.title = `${VIEWS[name].title} · AYBMail`;
    if (window.location.hash !== `#${name}`) {
        history.replaceState(null, "", `#${name}`);
    }
    const sidebar = bootstrap.Offcanvas.getInstance($("sidebar"));
    if (sidebar) sidebar.hide();
}

function onViewEnter(name) {
    if (name === "activity") quiet(loadHistory());
    if (name === "scheduled") quiet(loadJobs());
    quiet(loadSummary());
}

function navigate(name) {
    if (window.location.hash === `#${name}`) {
        showView(name);
        onViewEnter(name);
    } else {
        window.location.hash = name;
    }
}

function setNavCount(id, value) {
    const el = $(id);
    el.textContent = String(value);
    el.classList.toggle("d-none", !value);
}

function updateSegmentCounts(counts) {
    const map = {
        "": counts.sent + counts.simulated + counts.failed,
        sent: counts.sent,
        simulated: counts.simulated,
        failed: counts.failed,
    };
    document.querySelectorAll("#historyFilter button").forEach((btn) => {
        let span = btn.querySelector(".segmented-count");
        if (!span) {
            span = document.createElement("span");
            span.className = "segmented-count";
            btn.appendChild(span);
        }
        span.textContent = String(map[btn.dataset.status] ?? 0);
    });
}

function applyVaultMetadata(vault) {
    if (!vault) return;
    state.vault = vault;
    const configured = Boolean(vault.smtp_configured);
    const dry = Boolean(vault.dry_run);

    $("testModeBanner").classList.toggle("d-none", !dry);
    $("smtpMissingBanner").classList.toggle("d-none", configured || dry);
    $("navSettingsDot").classList.toggle("d-none", configured);

    const displayName = vault.sender_name || vault.masked_user || "No account connected";
    $("accountName").textContent = displayName;
    $("accountName").title = displayName;
    const initial = (vault.sender_name || vault.user || "").trim().charAt(0);
    $("accountAvatar").innerHTML = initial ? escapeHtml(initial) : `<i class="bi bi-person"></i>`;

    const statusEl = $("accountStatus");
    statusEl.classList.remove("is-live", "is-test", "is-off");
    let statusText = "Not connected";
    if (configured && dry) {
        statusEl.classList.add("is-test");
        statusText = "Connected · Test mode";
    } else if (configured) {
        statusEl.classList.add("is-live");
        statusText = "Connected · Live";
    } else if (dry) {
        statusEl.classList.add("is-test");
        statusText = "Test mode";
    } else {
        statusEl.classList.add("is-off");
    }
    statusEl.innerHTML = `<span class="status-dot"></span><span>${escapeHtml(statusText)}</span>`;

    if (configured) {
        $("composeFrom").textContent = vault.sender_name ? `${vault.sender_name} <${vault.user}>` : vault.user || "—";
    } else {
        $("composeFrom").innerHTML = `<span class="text-muted">No account connected.</span> <a href="#settings">Connect one</a>`;
    }

    const [badgeText, badgeTone] = configured ? ["Connected", "success"] : ["Not connected", "warning"];
    setBadge($("composeSmtpStatus"), badgeText, badgeTone);
    setBadge($("smtpStatusBadge"), badgeText, badgeTone);
    $("composeSmtpSender").textContent = vault.user || "—";
    $("composeSmtpHost").textContent = vault.host ? `${vault.host}:${vault.port}` : "—";
    $("composeDryRunStatus").innerHTML = dry
        ? `<span class="status-badge has-dot tone-info">Test mode</span>`
        : `<span class="status-badge has-dot tone-success">Live</span>`;

    $("appPasswordSavedBadge").classList.toggle("d-none", !vault.app_password_stored);
    $("securityHashAlgo").textContent = vault.password_hash_algorithm || "—";
    $("securityCipher").textContent = vault.secret_encryption_cipher || "—";
}

function fillSettingsForm(vault) {
    if (!vault) return;
    $("smtpHost").value = vault.host || "";
    $("smtpPort").value = vault.port || 587;
    $("smtpSecurityMode").value = vault.security_mode || "STARTTLS";
    $("smtpUser").value = vault.user || "";
    $("smtpSenderName").value = vault.sender_name || "";
    $("smtpAppPassword").value = "";
    $(vault.dry_run ? "sendModeTest" : "sendModeLive").checked = true;
    setSettingsDirty(false);
    updateProviderSelection();
}

function setSettingsDirty(dirty) {
    state.settingsDirty = dirty;
    const hint = $("smtpUnsavedHint");
    hint.textContent = dirty ? "Unsaved changes. Tests use your saved settings." : "Tests use your saved settings.";
    hint.classList.toggle("text-warning-emphasis", dirty);
}

function updateProviderSelection() {
    const host = $("smtpHost").value.trim().toLowerCase();
    let provider = "";
    document.querySelectorAll(".provider-option").forEach((opt) => {
        if (opt.dataset.host && opt.dataset.host === host) provider = opt.dataset.provider;
    });
    if (!provider && host) provider = "custom";
    document.querySelectorAll(".provider-option").forEach((opt) => {
        const active = opt.dataset.provider === provider;
        opt.classList.toggle("active", active);
        opt.setAttribute("aria-pressed", String(active));
    });
    $("smtpProviderHint").textContent = PROVIDER_HINTS[provider] || "Use an app-specific password from your email provider, not your regular password.";
}

function renderCampaignStatus(campaign) {
    if (!campaign) return;
    const total = campaign.total || 0;
    const processed = campaign.processed || 0;
    const failed = campaign.failed || 0;
    const running = Boolean(campaign.running);
    const pct = total > 0 ? Math.round((processed / total) * 100) : 0;
    state.campaignRunning = running;

    let label = "No campaign running";
    if (running) label = `Sending ${Math.min(processed + 1, total)} of ${total}…`;
    else if (total > 0) label = `Finished ${formatRelative(campaign.finished_at) || ""}`.trim();
    $("bulkStatusLabel").textContent = label;

    const badge = $("bulkStatusBadge");
    if (running) setBadge(badge, "Sending", "primary");
    else if (total > 0 && failed > 0) setBadge(badge, "Finished with errors", "warning");
    else if (total > 0) setBadge(badge, "Completed", "success");
    else setBadge(badge, "Idle", "neutral");

    $("bulkProgressText").textContent = `${processed} / ${total}`;
    const bar = $("bulkProgressBar");
    bar.style.width = `${pct}%`;
    bar.classList.toggle("is-running", running);
    $("bulkProgress").setAttribute("aria-valuenow", String(pct));
    $("bulkTotalCount").textContent = String(total);
    $("bulkSuccessCount").textContent = String(campaign.succeeded || 0);
    $("bulkFailCount").textContent = String(failed);

    const errBox = $("bulkLastError");
    errBox.textContent = campaign.last_error ? `Last error: ${campaign.last_error}` : "";
    errBox.classList.toggle("d-none", !campaign.last_error);

    updateBulkButton();

    if (running && !state.bulkPollTimer) {
        startBulkPolling();
    } else if (!running && state.bulkPollTimer) {
        stopBulkPolling();
        showToast(
            failed > 0 ? `List send finished. ${plural(failed, "email")} failed.` : "List send finished successfully.",
            failed > 0 ? "warning" : "success"
        );
        quiet(loadSummary());
        quiet(loadHistory());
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
    const counts = data.counts || {};
    state.counts = counts;
    $("statSent").textContent = Number(counts.sent || 0).toLocaleString();
    $("statSimulated").textContent = Number(counts.simulated || 0).toLocaleString();
    $("statJobs").textContent = Number(counts.active_jobs || 0).toLocaleString();
    $("statFailed").textContent = Number(counts.failed || 0).toLocaleString();
    setNavCount("navJobsCount", counts.active_jobs || 0);
    setNavCount("navTemplatesCount", counts.templates_count || 0);
    setNavCount("navFailedCount", counts.failed || 0);
    updateSegmentCounts({ sent: counts.sent || 0, simulated: counts.simulated || 0, failed: counts.failed || 0 });
    applyVaultMetadata(data.vault);
    if (!state.settingsDirty) fillSettingsForm(data.vault);
    renderCampaignStatus(data.campaign);
}

async function loadTemplates() {
    const data = await apiRequest("/api/templates");
    state.templates = data.templates || [];
    for (const id of ["composeTemplateSelect", "bulkTemplateSelect", "jobTemplateSelect"]) {
        const select = $(id);
        const previous = select.value;
        select.innerHTML = `<option value="">${state.templates.length ? "None" : "No templates yet"}</option>`;
        for (const tpl of state.templates) {
            const opt = document.createElement("option");
            opt.value = String(tpl.id);
            opt.textContent = tpl.name;
            select.appendChild(opt);
        }
        select.value = state.templates.some((t) => String(t.id) === previous) ? previous : "";
    }
    renderTemplates();
}

function renderTemplates() {
    const container = $("templatesList");
    const query = $("templateSearch").value.trim().toLowerCase();
    const list = query
        ? state.templates.filter((t) => `${t.name} ${t.subject} ${t.body}`.toLowerCase().includes(query))
        : state.templates;

    $("templatesCountLabel").textContent = state.templates.length
        ? query
            ? `${list.length} of ${state.templates.length}`
            : plural(state.templates.length, "template")
        : "";

    if (state.templates.length === 0) {
        container.innerHTML = `<div class="panel">${emptyStateHtml({
            icon: "bi-file-earmark-plus",
            title: "No templates yet",
            text: "Use the form to save a message you send often. You can reuse it in any email, list send or schedule.",
        })}</div>`;
        return;
    }
    if (list.length === 0) {
        container.innerHTML = `<div class="panel">${emptyStateHtml({
            icon: "bi-search",
            title: "No matching templates",
            text: `Nothing matches "${$("templateSearch").value.trim()}". Try a different search.`,
        })}</div>`;
        return;
    }

    container.innerHTML = list
        .map((tpl) => {
            const editing = state.editingTemplateId === tpl.id;
            const snippet = (tpl.body || "").slice(0, 280);
            const updated = formatRelative(tpl.updated_at);
            return `
            <article class="template-card${editing ? " is-editing" : ""}">
                <div class="template-card-head">
                    <span class="template-card-icon"><i class="bi bi-file-earmark-text"></i></span>
                    <div class="min-w-0 flex-grow-1">
                        <h3 class="template-name">${escapeHtml(tpl.name)}</h3>
                        <div class="template-meta">${editing ? "Editing now" : updated ? `Updated ${escapeHtml(updated)}` : ""}</div>
                    </div>
                </div>
                <div class="template-subject" title="${escapeHtml(tpl.subject)}">${escapeHtml(tpl.subject)}</div>
                <div class="template-snippet">${snippet ? escapeHtml(snippet) : `<span class="fst-italic">No message body</span>`}</div>
                <div class="template-actions">
                    <div class="dropdown">
                        <button class="btn btn-sm btn-outline-secondary dropdown-toggle" type="button" data-bs-toggle="dropdown" aria-expanded="false">
                            <i class="bi bi-send"></i>Use
                        </button>
                        <ul class="dropdown-menu">
                            <li><button class="dropdown-item" type="button" data-action="use-compose" data-id="${tpl.id}"><i class="bi bi-pencil-square"></i>In a new email</button></li>
                            <li><button class="dropdown-item" type="button" data-action="use-bulk" data-id="${tpl.id}"><i class="bi bi-people"></i>For a list send</button></li>
                            <li><button class="dropdown-item" type="button" data-action="use-job" data-id="${tpl.id}"><i class="bi bi-calendar-event"></i>In a schedule</button></li>
                        </ul>
                    </div>
                    <button class="btn btn-icon btn-sm btn-ghost ms-auto" type="button" data-action="edit" data-id="${tpl.id}" aria-label="Edit ${escapeHtml(tpl.name)}" title="Edit">
                        <i class="bi bi-pencil"></i>
                    </button>
                    <button class="btn btn-icon btn-sm btn-ghost text-danger" type="button" data-action="delete" data-id="${tpl.id}" aria-label="Delete ${escapeHtml(tpl.name)}" title="Delete">
                        <i class="bi bi-trash3"></i>
                    </button>
                </div>
            </article>`;
        })
        .join("");
}

function formatRepeatLabel(minutes) {
    if (!minutes) return "Once";
    const labels = { 15: "Every 15 min", 60: "Hourly", 360: "Every 6 h", 1440: "Daily", 10080: "Weekly" };
    if (labels[minutes]) return labels[minutes];
    if (minutes % 10080 === 0) return `Every ${minutes / 10080} wk`;
    if (minutes % 1440 === 0) return `Every ${minutes / 1440} d`;
    if (minutes % 60 === 0) return `Every ${minutes / 60} h`;
    return `Every ${minutes} min`;
}

async function loadJobs() {
    const tbody = $("jobsTableBody");
    if (!tbody.children.length) tbody.innerHTML = loadingRowHtml(5);
    const data = await apiRequest("/api/jobs");
    state.jobs = data.jobs || [];
    renderJobs();
}

function renderJobs() {
    const tbody = $("jobsTableBody");
    if (state.jobs.length === 0) {
        tbody.innerHTML = `<tr><td colspan="5" class="empty-cell">${emptyStateHtml({
            icon: "bi-calendar-plus",
            title: "No scheduled emails",
            text: "Use the form to plan an email for later, or set one to repeat automatically.",
        })}</td></tr>`;
        return;
    }
    tbody.innerHTML = state.jobs
        .map((job) => {
            const finished = job.status === "completed";
            const whenMain = finished ? (job.last_run_at ? formatLocalDate(job.last_run_at) : "—") : formatLocalDate(job.run_at);
            const whenSub = finished
                ? job.last_run_at ? `Sent ${formatRelative(job.last_run_at)}` : ""
                : job.status === "paused" ? "Paused" : formatRelative(job.run_at);
            const recipients = splitAddresses(job.recipients);
            const toggle =
                job.status === "active" || job.status === "paused"
                    ? `<button class="btn btn-icon btn-sm btn-ghost job-toggle" type="button" data-id="${job.id}" aria-label="${job.status === "active" ? "Pause" : "Resume"} ${escapeHtml(job.name)}" title="${job.status === "active" ? "Pause" : "Resume"}">
                           <i class="bi ${job.status === "active" ? "bi-pause-fill" : "bi-play-fill"}"></i>
                       </button>`
                    : "";
            return `
            <tr>
                <td>
                    <div class="cell-primary cell-truncate" title="${escapeHtml(job.name)}">${escapeHtml(job.name)}</div>
                    <div class="cell-secondary cell-truncate" title="${escapeHtml(job.recipients)}">${escapeHtml(recipients.length > 1 ? `${recipients[0]} +${recipients.length - 1} more` : job.recipients)}</div>
                </td>
                <td class="text-nowrap">
                    <div>${escapeHtml(whenMain)}</div>
                    <div class="cell-secondary">${escapeHtml(whenSub)}</div>
                </td>
                <td><span class="type-tag"><i class="bi ${job.interval_minutes ? "bi-arrow-repeat" : "bi-1-circle"}"></i>${escapeHtml(formatRepeatLabel(job.interval_minutes))}</span></td>
                <td>
                    ${statusBadge(job.status)}
                    ${job.last_result ? `<div class="cell-secondary cell-truncate cell-truncate-sm mt-1" title="${escapeHtml(job.last_result)}">${escapeHtml(job.last_result)}</div>` : ""}
                </td>
                <td class="text-end">
                    <div class="row-actions">
                        ${toggle}
                        <button class="btn btn-icon btn-sm btn-ghost text-danger job-delete" type="button" data-id="${job.id}" aria-label="Delete ${escapeHtml(job.name)}" title="Delete">
                            <i class="bi bi-trash3"></i>
                        </button>
                    </div>
                </td>
            </tr>`;
        })
        .join("");
}

function setHistoryFilter(status, { load = true } = {}) {
    state.historyStatus = status;
    document.querySelectorAll("#historyFilter button").forEach((btn) => {
        const active = btn.dataset.status === status;
        btn.classList.toggle("active", active);
        btn.setAttribute("aria-pressed", String(active));
    });
    if (load) quiet(loadHistory());
}

async function loadHistory() {
    const requestId = ++state.historyRequestId;
    const tbody = $("historyTableBody");
    if (!tbody.children.length) tbody.innerHTML = loadingRowHtml(7);
    const query = $("historySearch").value.trim();
    const params = new URLSearchParams();
    if (state.historyStatus) params.set("status", state.historyStatus);
    if (query) params.set("q", query);
    const data = await apiRequest(`/api/emails/history?${params.toString()}`);
    if (requestId !== state.historyRequestId) return;
    const logs = data.logs || [];
    state.logs = logs;
    const filtered = Boolean(query || state.historyStatus);

    $("historyFooter").textContent = logs.length
        ? `Showing ${plural(logs.length, "entry", "entries")}${logs.length >= 100 ? " (most recent first)" : ""}.`
        : "";
    $("historyFooter").classList.toggle("d-none", !logs.length);

    if (logs.length === 0) {
        tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">${
            filtered
                ? emptyStateHtml({
                      icon: "bi-search",
                      title: "No matching activity",
                      text: "Try a different search term or status filter.",
                      actionHtml: `<button type="button" class="btn btn-outline-secondary btn-sm" data-action="clear-filters">Clear filters</button>`,
                  })
                : emptyStateHtml({
                      icon: "bi-inbox",
                      title: "No activity yet",
                      text: "Emails you send, test or schedule will show up here.",
                      actionHtml: `<a href="#compose" class="btn btn-primary btn-sm"><i class="bi bi-pencil-square"></i>Write an email</a>`,
                  })
        }</td></tr>`;
        return;
    }

    tbody.innerHTML = logs
        .map((log) => {
            const [modeLabel, modeIcon] = MODE_META[log.mode] || [log.mode, "bi-envelope"];
            const retryBtn =
                log.status === "failed"
                    ? `<button class="btn btn-outline-primary btn-sm history-retry" type="button" data-id="${log.id}">
                           <i class="bi bi-arrow-clockwise"></i>Retry
                       </button>`
                    : "";
            return `
            <tr>
                <td class="text-nowrap">
                    <div title="${escapeHtml(formatLocalDate(log.created_at))}">${escapeHtml(formatRelative(log.created_at) || formatLocalDate(log.created_at))}</div>
                    <div class="cell-secondary">${escapeHtml(formatLocalDate(log.created_at))}</div>
                </td>
                <td><div class="cell-truncate cell-truncate-sm" title="${escapeHtml(log.recipients)}">${escapeHtml(log.recipients)}</div></td>
                <td><div class="cell-truncate" title="${escapeHtml(log.subject)}">${log.subject ? escapeHtml(log.subject) : `<span class="text-muted fst-italic">No subject</span>`}</div></td>
                <td><span class="type-tag"><i class="bi ${modeIcon}"></i>${escapeHtml(modeLabel)}</span></td>
                <td>${statusBadge(log.status)}</td>
                <td><div class="cell-secondary cell-truncate cell-truncate-sm" title="${escapeHtml(log.detail)}">${escapeHtml(log.detail)}</div></td>
                <td class="text-end"><div class="row-actions">${retryBtn}</div></td>
            </tr>`;
        })
        .join("");
}

async function refreshAll() {
    try {
        await Promise.all([loadSummary(), loadTemplates(), loadJobs(), loadHistory()]);
    } catch (err) {
        if (state.authenticated) showToast(err.message, "danger");
    }
}

function scorePassword(pw) {
    if (!pw) return 0;
    if (pw.length < 8) return 1;
    let score = 1;
    if (pw.length >= 12) score++;
    if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) score++;
    if (/\d/.test(pw)) score++;
    if (/[^A-Za-z0-9]/.test(pw)) score++;
    return Math.min(4, Math.max(1, score - 1));
}

function updateStrength(inputId, meterId, labelId, defaultText) {
    const pw = $(inputId).value;
    const score = scorePassword(pw);
    $(meterId).dataset.score = String(score);
    const labels = ["", "Weak", "Fair", "Good", "Strong"];
    let text = defaultText;
    if (pw && pw.length < 8) text = `Too short. Use at least 8 characters (${pw.length}/8).`;
    else if (pw) text = `Strength: ${labels[score]}`;
    $(labelId).textContent = text;
}

function checkPasswordMatch(pwId, confirmId) {
    const confirmEl = $(confirmId);
    const mismatch = confirmEl.value !== "" && confirmEl.value !== $(pwId).value;
    confirmEl.classList.toggle("is-invalid", mismatch);
    return !mismatch;
}

function setDefaultJobRunTime() {
    const input = $("jobRunAt");
    input.min = toLocalInputValue(new Date());
    if (!input.value) {
        input.value = toLocalInputValue(new Date(Date.now() + 5 * 60000));
    }
}

function applyJobQuickTime(preset) {
    const dt = new Date();
    if (preset === "hour") {
        dt.setTime(dt.getTime() + 60 * 60000);
        dt.setMinutes(Math.ceil(dt.getMinutes() / 5) * 5, 0, 0);
    } else if (preset === "tomorrow") {
        dt.setDate(dt.getDate() + 1);
        dt.setHours(9, 0, 0, 0);
    } else if (preset === "monday") {
        const daysUntil = ((8 - dt.getDay()) % 7) || 7;
        dt.setDate(dt.getDate() + daysUntil);
        dt.setHours(9, 0, 0, 0);
    }
    $("jobRunAt").min = toLocalInputValue(new Date());
    $("jobRunAt").value = toLocalInputValue(dt);
}

function setComposeError(field, message) {
    const row = $(`compose${field}Row`);
    const err = $(`compose${field}Error`);
    if (row) row.classList.toggle("is-invalid", Boolean(message));
    if (field === "Body") $("composeBody").classList.toggle("is-invalid", Boolean(message));
    err.textContent = message || "";
    err.classList.toggle("d-none", !message);
}

function validateComposeField(field) {
    const input = $(`compose${field}`);
    const value = input.value.trim();
    let message = "";
    if (field === "To" || field === "Cc" || field === "Bcc") {
        const items = splitAddresses(value);
        const invalid = items.find((item) => !EMAIL_RE.test(item));
        if (field === "To" && items.length === 0) message = "Add at least one recipient.";
        else if (invalid) message = `"${invalid}" isn't a valid email address.`;
    } else if (field === "Subject" && !value) {
        message = "Add a subject line.";
    } else if (field === "Body" && !value) {
        message = "Write a message before sending.";
    }
    setComposeError(field, message);
    return !message;
}

function validateCompose() {
    const fields = ["To", "Cc", "Bcc", "Subject", "Body"];
    let firstInvalid = null;
    for (const field of fields) {
        if (!validateComposeField(field) && !firstInvalid) firstInvalid = field;
    }
    if (firstInvalid === "Cc" || firstInvalid === "Bcc") setCcBccVisible(true);
    if (firstInvalid) $(`compose${firstInvalid}`).focus();
    return !firstInvalid;
}

function setCcBccVisible(visible) {
    $("ccBccRows").classList.toggle("d-none", !visible);
    $("toggleCcBccBtn").setAttribute("aria-expanded", String(visible));
    $("toggleCcBccBtn").textContent = visible ? "Hide Cc / Bcc" : "Cc / Bcc";
}

function updateComposeCharCount() {
    const len = $("composeBody").value.length;
    $("composeCharCount").textContent = `${len.toLocaleString()} character${len === 1 ? "" : "s"}`;
}

function attachmentsTotal() {
    return state.attachments.reduce((sum, file) => sum + file.size, 0);
}

function addAttachments(fileList) {
    for (const file of fileList) {
        const duplicate = state.attachments.some(
            (a) => a.name === file.name && a.size === file.size && a.lastModified === file.lastModified
        );
        if (!duplicate) state.attachments.push(file);
    }
    renderAttachments();
}

function renderAttachments() {
    const list = $("attachmentList");
    if (!state.attachments.length) {
        list.innerHTML = "";
        list.classList.remove("is-over-limit");
        return;
    }
    const total = attachmentsTotal();
    const over = total > MAX_ATTACHMENT_BYTES;
    list.classList.toggle("is-over-limit", over);
    list.innerHTML =
        state.attachments
            .map(
                (file, idx) => `
            <span class="attachment-chip">
                <i class="bi bi-file-earmark"></i>
                <span class="attachment-name" title="${escapeHtml(file.name)}">${escapeHtml(file.name)}</span>
                <span class="attachment-size">${formatBytes(file.size)}</span>
                <button type="button" class="attachment-remove" data-index="${idx}" aria-label="Remove ${escapeHtml(file.name)}"><i class="bi bi-x"></i></button>
            </span>`
            )
            .join("") +
        `<div class="attachment-total">${plural(state.attachments.length, "file")} · ${formatBytes(total)}${over ? ". That's over the 12 MB limit, so remove some files." : ""}</div>`;
}

function composeHasContent() {
    return (
        ["composeTo", "composeCc", "composeBcc", "composeSubject", "composeBody"].some((id) => $(id).value.trim()) ||
        state.attachments.length > 0
    );
}

function resetCompose() {
    $("composeForm").reset();
    state.attachments = [];
    renderAttachments();
    ["To", "Cc", "Bcc", "Subject", "Body"].forEach((f) => setComposeError(f, ""));
    setCcBccVisible(false);
    updateComposeCharCount();
}

function parseBulkRecipients(text) {
    const valid = [];
    const invalid = [];
    const seen = new Set();
    let duplicates = 0;
    String(text || "")
        .split(/\r?\n/)
        .forEach((line, idx) => {
            const cleaned = line.trim();
            if (!cleaned) return;
            const comma = cleaned.indexOf(",");
            const email = (comma === -1 ? cleaned : cleaned.slice(0, comma)).trim();
            const name = comma === -1 ? "" : cleaned.slice(comma + 1).trim();
            if (!EMAIL_RE.test(email)) {
                invalid.push({ line: idx + 1, value: email || cleaned });
                return;
            }
            const key = email.toLowerCase();
            if (seen.has(key)) {
                duplicates++;
                return;
            }
            seen.add(key);
            valid.push({ email, name: name || email.split("@")[0] });
        });
    return { valid, invalid, duplicates };
}

function renderVariables(text, vars) {
    return escapeHtml(text).replace(/\{\{(name|email)\}\}/g, (_, key) => `<span class="var-highlight">${escapeHtml(vars[key])}</span>`);
}

function updateBulkSummary() {
    const parsed = parseBulkRecipients($("bulkRecipients").value);
    const { valid, invalid, duplicates } = parsed;
    const summary = $("bulkRecipientSummary");
    if (!valid.length && !invalid.length) {
        summary.innerHTML = `<span class="summary-chip"><i class="bi bi-person-plus"></i>No recipients yet</span>`;
    } else {
        const chips = [];
        if (valid.length) chips.push(`<span class="summary-chip tone-success"><i class="bi bi-check-circle"></i>${plural(valid.length, "recipient")}</span>`);
        if (invalid.length) {
            const lines = invalid.slice(0, 5).map((i) => i.line).join(", ");
            const more = invalid.length > 5 ? "…" : "";
            chips.push(
                `<span class="summary-chip tone-danger" title="${escapeHtml(invalid.map((i) => `Line ${i.line}: ${i.value}`).join("\n"))}"><i class="bi bi-x-circle"></i>${plural(invalid.length, "invalid line")} (line ${lines}${more})</span>`
            );
        }
        if (duplicates) chips.push(`<span class="summary-chip tone-warning"><i class="bi bi-files"></i>${plural(duplicates, "duplicate")} skipped</span>`);
        summary.innerHTML = chips.join("");
    }
    $("bulkRecipients").classList.toggle("is-invalid", invalid.length > 0);

    const sample = valid[0] || SAMPLE_RECIPIENT;
    $("bulkPreviewCaption").textContent = valid.length
        ? `The email ${sample.email} will receive.`
        : "Example using a sample recipient.";
    $("bulkPreviewTo").textContent = sample.name && sample.name !== sample.email.split("@")[0] ? `${sample.name} <${sample.email}>` : sample.email;
    const subject = $("bulkSubject").value;
    const body = $("bulkBody").value;
    $("bulkPreviewSubject").innerHTML = subject ? renderVariables(subject, sample) : `<span class="text-muted fw-normal">No subject</span>`;
    $("bulkPreviewBody").innerHTML = body ? renderVariables(body, sample) : `<span class="text-muted">Your message will appear here.</span>`;

    state.bulkParsed = parsed;
    updateBulkButton();
}

function updateBulkButton() {
    const btn = $("bulkStartBtn");
    if (btn.getAttribute("aria-busy") === "true") return;
    const count = state.bulkParsed ? state.bulkParsed.valid.length : 0;
    const label = $("bulkStartLabel");
    if (label) {
        label.textContent = state.campaignRunning
            ? "Sending in progress…"
            : count
                ? `Send to ${plural(count, "recipient")}`
                : "Send to list";
    }
    btn.disabled = state.campaignRunning;
    const delay = Math.max(0, Math.min(30, Number($("bulkDelay").value) || 0));
    $("bulkEta").textContent = count > 1 && delay > 0 && !state.campaignRunning ? `Takes about ${formatDuration((count - 1) * delay)}` : "";
}

function parseCsvLine(line) {
    const cells = [];
    let current = "";
    let quoted = false;
    for (let i = 0; i < line.length; i++) {
        const ch = line[i];
        if (ch === '"') {
            if (quoted && line[i + 1] === '"') {
                current += '"';
                i++;
            } else {
                quoted = !quoted;
            }
        } else if ((ch === "," || ch === ";" || ch === "\t") && !quoted) {
            cells.push(current.trim());
            current = "";
        } else {
            current += ch;
        }
    }
    cells.push(current.trim());
    return cells;
}

function importRecipientsFile(file) {
    if (!file) return;
    if (file.size > 2 * 1024 * 1024) {
        showToast("That file is too large. Import files up to 2 MB.", "danger");
        return;
    }
    const reader = new FileReader();
    reader.onload = () => {
        const rows = String(reader.result || "")
            .split(/\r?\n/)
            .map((line) => line.trim())
            .filter(Boolean)
            .map(parseCsvLine);
        const lines = [];
        for (const cells of rows) {
            const emailIdx = cells.findIndex((c) => c.includes("@"));
            if (emailIdx === -1) continue;
            const email = cells[emailIdx];
            const name = cells.find((c, i) => i !== emailIdx && c) || "";
            lines.push(name ? `${email}, ${name.replace(/,/g, " ")}` : email);
        }
        if (!lines.length) {
            showToast("No email addresses were found in that file.", "warning");
            return;
        }
        const textarea = $("bulkRecipients");
        const existing = textarea.value.trim();
        textarea.value = existing ? `${existing}\n${lines.join("\n")}` : lines.join("\n");
        updateBulkSummary();
        showToast(`Imported ${plural(lines.length, "line")} from ${file.name}.`, "success");
    };
    reader.onerror = () => showToast("Couldn't read that file.", "danger");
    reader.readAsText(file);
}

function insertVariable(chip) {
    const group = chip.closest(".var-chips");
    const form = chip.closest("form");
    let target = state.lastVarTarget;
    if (!target || !form || !form.contains(target)) target = $(group.dataset.defaultTarget);
    const token = chip.dataset.var;
    const start = target.selectionStart ?? target.value.length;
    const end = target.selectionEnd ?? target.value.length;
    target.value = target.value.slice(0, start) + token + target.value.slice(end);
    target.focus();
    const caret = start + token.length;
    target.setSelectionRange(caret, caret);
    target.dispatchEvent(new Event("input", { bubbles: true }));
}

async function applyTemplate(tpl, target) {
    const fields = {
        compose: ["composeSubject", "composeBody", "composeTemplateSelect"],
        bulk: ["bulkSubject", "bulkBody", "bulkTemplateSelect"],
        job: ["jobSubject", "jobBody", "jobTemplateSelect"],
    }[target];
    const [subjectId, bodyId, selectId] = fields;
    const subjectEl = $(subjectId);
    const bodyEl = $(bodyId);
    const hasOther =
        (subjectEl.value.trim() && subjectEl.value !== tpl.subject) || (bodyEl.value.trim() && bodyEl.value !== tpl.body);
    if (hasOther) {
        const ok = await confirmAction({
            title: "Replace your current message?",
            message: `"${tpl.name}" will replace the subject and message you've already written.`,
            confirmLabel: "Replace",
            variant: "primary",
            icon: "bi-arrow-repeat",
        });
        if (!ok) return false;
    }
    subjectEl.value = tpl.subject;
    bodyEl.value = tpl.body;
    $(selectId).value = String(tpl.id);
    if (target === "compose") {
        updateComposeCharCount();
        setComposeError("Subject", "");
        setComposeError("Body", "");
    }
    if (target === "bulk") updateBulkSummary();
    return true;
}

function startEditTemplate(tpl) {
    state.editingTemplateId = tpl.id;
    $("templateId").value = String(tpl.id);
    $("templateName").value = tpl.name;
    $("templateSubject").value = tpl.subject;
    $("templateBody").value = tpl.body;
    $("templateFormTitle").textContent = "Edit template";
    $("templateFormSubtitle").textContent = `Changes will update "${tpl.name}".`;
    $("templateSaveLabel").textContent = "Save changes";
    $("templateCancelBtn").textContent = "Cancel";
    renderTemplates();
    if (window.innerWidth < 1200) $("templateForm").scrollIntoView({ behavior: "smooth", block: "start" });
    $("templateName").focus({ preventScroll: true });
}

function resetTemplateForm() {
    $("templateForm").reset();
    $("templateId").value = "";
    state.editingTemplateId = null;
    $("templateFormTitle").textContent = "New template";
    $("templateFormSubtitle").textContent = "Save messages you send often.";
    $("templateSaveLabel").textContent = "Save template";
    $("templateCancelBtn").textContent = "Clear";
    renderTemplates();
}

function bindPasswordToggles() {
    document.querySelectorAll(".toggle-pw-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
            const target = $(btn.dataset.target);
            const hidden = target.type === "password";
            target.type = hidden ? "text" : "password";
            btn.querySelector("i").className = hidden ? "bi bi-eye-slash" : "bi bi-eye";
            btn.setAttribute("aria-label", hidden ? "Hide password" : "Show password");
        });
    });
}

function bindAuthEvents() {
    $("setupIncludeSmtp").addEventListener("change", (e) => {
        $("setupSmtpFields").classList.toggle("d-none", !e.target.checked);
    });

    document.querySelectorAll(".setup-preset-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
            $("setupSmtpHost").value = btn.dataset.host;
            $("setupSmtpPort").value = btn.dataset.port;
            $("setupSmtpSecurity").value = btn.dataset.mode;
            document.querySelectorAll(".setup-preset-btn").forEach((b) => b.classList.toggle("active", b === btn));
            $("setupSmtpUser").focus();
        });
    });

    $("setupSmtpPort").addEventListener("change", (e) => {
        const port = Number(e.target.value);
        if (port === 465) $("setupSmtpSecurity").value = "SSL";
        else if (port === 587) $("setupSmtpSecurity").value = "STARTTLS";
    });

    $("setupSmtpSecurity").addEventListener("change", (e) => {
        const currentPort = Number($("setupSmtpPort").value);
        if (e.target.value === "SSL" && currentPort === 587) $("setupSmtpPort").value = "465";
        else if (e.target.value === "STARTTLS" && currentPort === 465) $("setupSmtpPort").value = "587";
    });

    const defaultSetupHint = $("setupStrengthLabel").textContent;
    $("setupPassphrase").addEventListener("input", () => {
        updateStrength("setupPassphrase", "setupStrength", "setupStrengthLabel", defaultSetupHint);
        checkPasswordMatch("setupPassphrase", "setupConfirmPassphrase");
    });
    $("setupConfirmPassphrase").addEventListener("input", () => checkPasswordMatch("setupPassphrase", "setupConfirmPassphrase"));

    $("setupForm").addEventListener("submit", async (e) => {
        e.preventDefault();
        showAuthError("");
        if (!checkPasswordMatch("setupPassphrase", "setupConfirmPassphrase")) {
            $("setupConfirmPassphrase").focus();
            return;
        }
        const btn = $("setupBtn");
        setLoading(btn, true, "Creating account…");
        try {
            const payload = {
                passphrase: $("setupPassphrase").value,
                confirm_passphrase: $("setupConfirmPassphrase").value,
            };
            if ($("setupIncludeSmtp").checked) {
                payload.smtp = {
                    host: $("setupSmtpHost").value.trim(),
                    port: Number($("setupSmtpPort").value || 587),
                    user: $("setupSmtpUser").value.trim(),
                    app_password: $("setupSmtpPassword").value,
                    security_mode: $("setupSmtpSecurity").value,
                    dry_run: $("setupDryRun").checked,
                };
            }
            const data = await apiRequest("/api/auth/setup", { method: "POST", body: JSON.stringify(payload) });
            state.csrfToken = data.csrf_token;
            $("setupForm").reset();
            $("setupSmtpFields").classList.add("d-none");
            showToast("Your account is ready. Welcome to AYBMail!", "success");
            showDashboard();
        } catch (err) {
            showAuthError(err.message);
        } finally {
            setLoading(btn, false);
        }
    });

    const capsCheck = (e) => {
        if (typeof e.getModifierState === "function") {
            $("capsLockWarning").classList.toggle("d-none", !e.getModifierState("CapsLock"));
        }
    };
    $("loginPassphrase").addEventListener("keydown", capsCheck);
    $("loginPassphrase").addEventListener("keyup", capsCheck);
    $("loginPassphrase").addEventListener("blur", () => $("capsLockWarning").classList.add("d-none"));

    $("loginForm").addEventListener("submit", async (e) => {
        e.preventDefault();
        showAuthError("");
        const btn = $("loginBtn");
        setLoading(btn, true, "Signing in…");
        try {
            const data = await apiRequest("/api/auth/login", {
                method: "POST",
                body: JSON.stringify({ passphrase: $("loginPassphrase").value }),
            });
            state.csrfToken = data.csrf_token;
            $("loginPassphrase").value = "";
            showDashboard();
        } catch (err) {
            showAuthError(err.message);
            $("loginPassphrase").select();
        } finally {
            setLoading(btn, false);
        }
    });
}

function bindShellEvents() {
    document.querySelectorAll(".theme-toggle").forEach((btn) => btn.addEventListener("click", toggleTheme));

    window.addEventListener("hashchange", () => {
        if (!state.authenticated) return;
        const name = viewFromHash();
        showView(name);
        onViewEnter(name);
        window.scrollTo({ top: 0 });
    });

    document.addEventListener("visibilitychange", () => {
        if (document.visibilityState === "visible" && state.authenticated) {
            quiet(loadSummary());
            if (state.currentView === "activity") quiet(loadHistory());
            if (state.currentView === "scheduled") quiet(loadJobs());
        }
    });

    document.querySelectorAll(".stat-tile").forEach((tile) => {
        tile.addEventListener("click", () => {
            if (tile.dataset.filter !== undefined) setHistoryFilter(tile.dataset.filter, { load: false });
            navigate(tile.dataset.goto);
        });
    });

    $("logoutBtn").addEventListener("click", async () => {
        const btn = $("logoutBtn");
        setLoading(btn, true, "Signing out…");
        try {
            await apiRequest("/api/auth/logout", { method: "POST" });
        } catch {
            state.csrfToken = null;
        }
        setLoading(btn, false);
        lockUiState();
        showToast("You've been signed out.", "secondary");
    });

    window.addEventListener("dragover", (e) => {
        if (e.dataTransfer && Array.from(e.dataTransfer.types).includes("Files")) e.preventDefault();
    });
    window.addEventListener("drop", (e) => {
        if (e.dataTransfer && Array.from(e.dataTransfer.types).includes("Files")) e.preventDefault();
    });

    document.addEventListener("focusin", (e) => {
        if (e.target.classList && e.target.classList.contains("var-target")) state.lastVarTarget = e.target;
    });
    document.querySelectorAll(".var-chip").forEach((chip) => {
        chip.addEventListener("mousedown", (e) => e.preventDefault());
        chip.addEventListener("click", () => insertVariable(chip));
    });
}

function bindComposeEvents() {
    const form = $("composeForm");

    $("toggleCcBccBtn").addEventListener("click", () => {
        const visible = $("ccBccRows").classList.contains("d-none");
        setCcBccVisible(visible);
        if (visible) $("composeCc").focus();
    });

    ["To", "Cc", "Bcc", "Subject", "Body"].forEach((field) => {
        const input = $(`compose${field}`);
        input.addEventListener("blur", () => {
            if (input.value.trim() || field === "Cc" || field === "Bcc") validateComposeField(field);
        });
        input.addEventListener("input", () => {
            const err = $(`compose${field}Error`);
            if (!err.classList.contains("d-none")) validateComposeField(field);
        });
    });

    $("composeBody").addEventListener("input", updateComposeCharCount);

    $("composeTemplateSelect").addEventListener("change", async (e) => {
        const tpl = state.templates.find((t) => String(t.id) === e.target.value);
        if (!tpl) return;
        const applied = await applyTemplate(tpl, "compose");
        if (!applied) e.target.value = "";
    });

    const dropzone = $("composeDropzone");
    const fileInput = $("composeAttachments");
    dropzone.addEventListener("click", () => fileInput.click());
    dropzone.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            fileInput.click();
        }
    });
    ["dragenter", "dragover"].forEach((type) =>
        dropzone.addEventListener(type, (e) => {
            e.preventDefault();
            dropzone.classList.add("is-dragover");
        })
    );
    ["dragleave", "dragend"].forEach((type) => dropzone.addEventListener(type, () => dropzone.classList.remove("is-dragover")));
    dropzone.addEventListener("drop", (e) => {
        e.preventDefault();
        dropzone.classList.remove("is-dragover");
        if (e.dataTransfer && e.dataTransfer.files.length) addAttachments(e.dataTransfer.files);
    });
    fileInput.addEventListener("change", () => {
        addAttachments(fileInput.files);
        fileInput.value = "";
    });
    $("attachmentList").addEventListener("click", (e) => {
        const btn = e.target.closest(".attachment-remove");
        if (!btn) return;
        state.attachments.splice(Number(btn.dataset.index), 1);
        renderAttachments();
    });

    $("composeDiscardBtn").addEventListener("click", async () => {
        if (!composeHasContent()) {
            resetCompose();
            return;
        }
        const ok = await confirmAction({
            title: "Discard this draft?",
            message: "Your recipients, message and attachments will be cleared.",
            confirmLabel: "Discard",
            icon: "bi-trash3",
        });
        if (ok) {
            resetCompose();
            showToast("Draft discarded.", "secondary");
        }
    });

    form.addEventListener("keydown", (e) => {
        if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
            e.preventDefault();
            form.requestSubmit();
        }
    });

    form.addEventListener("submit", async (e) => {
        e.preventDefault();
        if (!validateCompose()) return;
        if (attachmentsTotal() > MAX_ATTACHMENT_BYTES) {
            showToast("Attachments are over the 12 MB limit. Remove some files and try again.", "danger");
            return;
        }
        if (state.vault && !state.vault.smtp_configured && !state.vault.dry_run) {
            showToast("Connect an email account in Settings before sending.", "warning");
            return;
        }
        const btn = $("composeSendBtn");
        setLoading(btn, true, "Sending…");
        try {
            const formData = new FormData();
            formData.append("to", $("composeTo").value);
            formData.append("cc", $("composeCc").value);
            formData.append("bcc", $("composeBcc").value);
            formData.append("subject", $("composeSubject").value);
            formData.append("body", $("composeBody").value);
            for (const file of state.attachments) formData.append("attachments", file);
            const count = splitAddresses($("composeTo").value).length;
            const data = await apiRequest("/api/emails/send", { method: "POST", body: formData });
            if (data.status === "simulated") {
                showToast("Test send complete. Test mode is on, so nothing was delivered.", "info");
            } else {
                showToast(`Email sent to ${plural(count, "recipient")}.`, "success");
            }
            resetCompose();
        } catch (err) {
            showToast(err.message, "danger");
        } finally {
            setLoading(btn, false);
            quiet(loadSummary());
            quiet(loadHistory());
        }
    });
}

function bindBulkEvents() {
    const form = $("bulkForm");
    const debouncedSummary = debounce(updateBulkSummary, 120);
    ["bulkRecipients", "bulkSubject", "bulkBody"].forEach((id) => $(id).addEventListener("input", debouncedSummary));
    $("bulkDelay").addEventListener("input", updateBulkButton);

    $("bulkTemplateSelect").addEventListener("change", async (e) => {
        const tpl = state.templates.find((t) => String(t.id) === e.target.value);
        if (!tpl) return;
        const applied = await applyTemplate(tpl, "bulk");
        if (!applied) e.target.value = "";
    });

    $("bulkImportFile").addEventListener("change", (e) => {
        importRecipientsFile(e.target.files[0]);
        e.target.value = "";
    });

    form.addEventListener("keydown", (e) => {
        if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
            e.preventDefault();
            form.requestSubmit();
        }
    });

    form.addEventListener("submit", async (e) => {
        e.preventDefault();
        updateBulkSummary();
        const { valid, invalid } = state.bulkParsed;
        if (!valid.length && !invalid.length) {
            showToast("Add at least one recipient.", "warning");
            $("bulkRecipients").focus();
            return;
        }
        if (invalid.length) {
            showToast(`Fix ${plural(invalid.length, "invalid line")} before sending (line ${invalid[0].line}).`, "danger");
            $("bulkRecipients").focus();
            return;
        }
        if (!$("bulkSubject").value.trim()) {
            showToast("Add a subject line.", "warning");
            $("bulkSubject").focus();
            return;
        }
        if (!$("bulkBody").value.trim()) {
            showToast("Write a message before sending.", "warning");
            $("bulkBody").focus();
            return;
        }
        const dry = Boolean(state.vault && state.vault.dry_run);
        if (state.vault && !state.vault.smtp_configured && !dry) {
            showToast("Connect an email account in Settings before sending.", "warning");
            return;
        }
        const delay = Math.max(0, Math.min(30, Number($("bulkDelay").value) || 0));
        const duration = valid.length > 1 && delay > 0 ? ` It will take about ${formatDuration((valid.length - 1) * delay)}.` : "";
        const ok = await confirmAction({
            title: `Send to ${plural(valid.length, "recipient")}?`,
            message: dry
                ? `Test mode is on, so these emails will be simulated and not delivered.${duration}`
                : `Each person will receive a personalized email. This can't be undone.${duration}`,
            confirmLabel: dry ? "Run test send" : "Send now",
            variant: "primary",
            icon: "bi-send",
        });
        if (!ok) return;

        const btn = $("bulkStartBtn");
        setLoading(btn, true, "Starting…");
        try {
            const data = await apiRequest("/api/emails/bulk", {
                method: "POST",
                body: JSON.stringify({
                    recipients: $("bulkRecipients").value,
                    subject: $("bulkSubject").value,
                    body: $("bulkBody").value,
                    delay_seconds: delay,
                }),
            });
            showToast(`Sending to ${plural(valid.length, "recipient")}. You can follow the progress here.`, "primary");
            setLoading(btn, false);
            renderCampaignStatus(data.campaign);
        } catch (err) {
            showToast(err.message, "danger");
        } finally {
            setLoading(btn, false);
            updateBulkButton();
        }
    });
}

function bindJobEvents() {
    document.querySelectorAll(".job-quick-time").forEach((btn) => {
        btn.addEventListener("click", () => applyJobQuickTime(btn.dataset.preset));
    });

    $("jobTemplateSelect").addEventListener("change", async (e) => {
        const tpl = state.templates.find((t) => String(t.id) === e.target.value);
        if (!tpl) return;
        const applied = await applyTemplate(tpl, "job");
        if (!applied) e.target.value = "";
    });

    $("jobForm").addEventListener("submit", async (e) => {
        e.preventDefault();
        const recipients = splitAddresses($("jobRecipients").value);
        const badRecipient = recipients.find((r) => !EMAIL_RE.test(r));
        if (badRecipient) {
            showToast(`"${badRecipient}" isn't a valid email address.`, "danger");
            $("jobRecipients").focus();
            return;
        }
        const localDt = new Date($("jobRunAt").value);
        if (Number.isNaN(localDt.getTime())) {
            showToast("Choose a valid date and time.", "danger");
            $("jobRunAt").focus();
            return;
        }
        if (localDt.getTime() < Date.now() - 60000) {
            showToast("That time is in the past. Choose a future date and time.", "danger");
            $("jobRunAt").focus();
            return;
        }
        const btn = $("jobSubmitBtn");
        setLoading(btn, true, "Scheduling…");
        try {
            const name = $("jobName").value.trim();
            await apiRequest("/api/jobs", {
                method: "POST",
                body: JSON.stringify({
                    name,
                    recipients: $("jobRecipients").value,
                    subject: $("jobSubject").value,
                    body: $("jobBody").value,
                    run_at: localDt.toISOString(),
                    interval_minutes: Number($("jobInterval").value || 0),
                }),
            });
            showToast(`"${name}" is scheduled for ${formatLocalDate(localDt.toISOString())}.`, "success");
            $("jobForm").reset();
            setDefaultJobRunTime();
            await Promise.all([loadJobs(), loadSummary()]);
        } catch (err) {
            showToast(err.message, "danger");
        } finally {
            setLoading(btn, false);
        }
    });

    $("refreshJobsBtn").addEventListener("click", async () => {
        const btn = $("refreshJobsBtn");
        btn.disabled = true;
        await quiet(Promise.all([loadJobs(), loadSummary()]));
        btn.disabled = false;
    });

    $("jobsTableBody").addEventListener("click", async (e) => {
        const toggleBtn = e.target.closest(".job-toggle");
        const deleteBtn = e.target.closest(".job-delete");
        if (toggleBtn) {
            toggleBtn.disabled = true;
            try {
                const res = await apiRequest(`/api/jobs/${toggleBtn.dataset.id}/toggle`, { method: "POST" });
                showToast(res.status === "paused" ? "Schedule paused." : "Schedule resumed.", "info");
                await Promise.all([loadJobs(), loadSummary()]);
            } catch (err) {
                showToast(err.message, "danger");
                toggleBtn.disabled = false;
            }
        } else if (deleteBtn) {
            const job = state.jobs.find((j) => String(j.id) === deleteBtn.dataset.id);
            const ok = await confirmAction({
                title: "Delete this schedule?",
                message: `"${job ? job.name : "This schedule"}" will stop sending. This can't be undone.`,
                confirmLabel: "Delete schedule",
                icon: "bi-trash3",
            });
            if (!ok) return;
            try {
                await apiRequest(`/api/jobs/${deleteBtn.dataset.id}`, { method: "DELETE" });
                showToast("Schedule deleted.", "secondary");
                await Promise.all([loadJobs(), loadSummary()]);
            } catch (err) {
                showToast(err.message, "danger");
            }
        }
    });
}

function bindTemplateEvents() {
    $("templateForm").addEventListener("submit", async (e) => {
        e.preventDefault();
        const btn = $("templateSaveBtn");
        const editing = Boolean($("templateId").value);
        setLoading(btn, true, "Saving…");
        try {
            const idVal = $("templateId").value;
            await apiRequest("/api/templates", {
                method: "POST",
                body: JSON.stringify({
                    id: idVal ? Number(idVal) : null,
                    name: $("templateName").value,
                    subject: $("templateSubject").value,
                    body: $("templateBody").value,
                }),
            });
            setLoading(btn, false);
            showToast(editing ? "Template updated." : "Template saved.", "success");
            resetTemplateForm();
            await loadTemplates();
            quiet(loadSummary());
        } catch (err) {
            showToast(err.message, "danger");
        } finally {
            setLoading(btn, false);
        }
    });

    $("templateCancelBtn").addEventListener("click", resetTemplateForm);
    $("templateSearch").addEventListener("input", debounce(renderTemplates, 100));

    $("templatesList").addEventListener("click", async (e) => {
        const btn = e.target.closest("[data-action]");
        if (!btn) return;
        const tpl = state.templates.find((t) => String(t.id) === btn.dataset.id);
        if (!tpl) return;
        const action = btn.dataset.action;

        if (action === "use-compose" || action === "use-bulk" || action === "use-job") {
            const target = { "use-compose": "compose", "use-bulk": "bulk", "use-job": "job" }[action];
            const applied = await applyTemplate(tpl, target);
            if (!applied) return;
            navigate(target === "job" ? "scheduled" : target);
            showToast(`"${tpl.name}" loaded.`, "info");
        } else if (action === "edit") {
            startEditTemplate(tpl);
        } else if (action === "delete") {
            const ok = await confirmAction({
                title: `Delete "${tpl.name}"?`,
                message: "This template will be removed permanently. Emails you've already sent aren't affected.",
                confirmLabel: "Delete template",
                icon: "bi-trash3",
            });
            if (!ok) return;
            try {
                await apiRequest(`/api/templates/${tpl.id}`, { method: "DELETE" });
                if (state.editingTemplateId === tpl.id) resetTemplateForm();
                showToast("Template deleted.", "secondary");
                await loadTemplates();
                quiet(loadSummary());
            } catch (err) {
                showToast(err.message, "danger");
            }
        }
    });
}

function bindHistoryEvents() {
    $("historyFilter").addEventListener("click", (e) => {
        const btn = e.target.closest("button[data-status]");
        if (btn) setHistoryFilter(btn.dataset.status);
    });
    $("historySearch").addEventListener("input", debounce(() => quiet(loadHistory()), 250));

    $("historyTableBody").addEventListener("click", async (e) => {
        if (e.target.closest("[data-action='clear-filters']")) {
            $("historySearch").value = "";
            setHistoryFilter("");
            return;
        }
        const retryBtn = e.target.closest(".history-retry");
        if (!retryBtn) return;
        const log = (state.logs || []).find((item) => String(item.id) === retryBtn.dataset.id);
        if (!log) return;
        if (!log.can_retry) {
            $("composeTo").value = log.recipients || "";
            $("composeSubject").value = log.subject || "";
            if (log.cc || log.bcc) {
                $("composeCc").value = log.cc || "";
                $("composeBcc").value = log.bcc || "";
                setCcBccVisible(true);
            }
            navigate("compose");
            $("composeBody").focus();
            showToast("Enter the message body and click Send to retry.", "info");
            return;
        }
        setLoading(retryBtn, true, "Retrying…");
        try {
            const data = await apiRequest(`/api/emails/history/${log.id}/retry`, { method: "POST" });
            showToast(
                data.status === "simulated" ? "Test retry complete." : "Email sent successfully!",
                data.status === "simulated" ? "info" : "success"
            );
            await Promise.all([loadHistory(), loadSummary()]);
        } catch (err) {
            showToast(err.message, "danger");
            await Promise.all([loadHistory(), loadSummary()]);
        } finally {
            setLoading(retryBtn, false);
        }
    });

    $("refreshHistoryBtn").addEventListener("click", async () => {
        const btn = $("refreshHistoryBtn");
        btn.disabled = true;
        await quiet(Promise.all([loadHistory(), loadSummary()]));
        btn.disabled = false;
    });

    $("clearHistoryBtn").addEventListener("click", async () => {
        const ok = await confirmAction({
            title: "Clear all activity?",
            message: "This permanently deletes your delivery history and resets the delivered, test and failed counters. This can't be undone.",
            confirmLabel: "Clear history",
            icon: "bi-trash3",
        });
        if (!ok) return;
        try {
            await apiRequest("/api/emails/history", { method: "DELETE" });
            showToast("Activity history cleared.", "secondary");
            await Promise.all([loadHistory(), loadSummary()]);
        } catch (err) {
            showToast(err.message, "danger");
        }
    });
}

function bindSettingsEvents() {
    const form = $("smtpSettingsForm");
    form.addEventListener("input", (e) => {
        if (e.target.id === "smtpHost") updateProviderSelection();
        setSettingsDirty(true);
    });
    form.addEventListener("change", (e) => {
        if (e.target.id === "smtpPort") {
            const port = Number(e.target.value);
            if (port === 465) $("smtpSecurityMode").value = "SSL";
            else if (port === 587) $("smtpSecurityMode").value = "STARTTLS";
        } else if (e.target.id === "smtpSecurityMode") {
            const currentPort = Number($("smtpPort").value);
            if (e.target.value === "SSL" && currentPort === 587) $("smtpPort").value = "465";
            else if (e.target.value === "STARTTLS" && currentPort === 465) $("smtpPort").value = "587";
        }
        setSettingsDirty(true);
    });

    document.querySelectorAll(".provider-option").forEach((opt) => {
        opt.addEventListener("click", () => {
            if (opt.dataset.host) {
                $("smtpHost").value = opt.dataset.host;
                $("smtpPort").value = opt.dataset.port;
                $("smtpSecurityMode").value = opt.dataset.mode;
                updateProviderSelection();
                $("smtpUser").focus();
            } else {
                const presetHosts = Array.from(document.querySelectorAll(".provider-option[data-host]")).map((o) => o.dataset.host);
                if (presetHosts.includes($("smtpHost").value.trim().toLowerCase())) $("smtpHost").value = "";
                document.querySelectorAll(".provider-option").forEach((o) => o.classList.toggle("active", o === opt));
                $("smtpProviderHint").textContent = PROVIDER_HINTS.custom;
                $("smtpHost").focus();
            }
            setSettingsDirty(true);
        });
    });

    form.addEventListener("submit", async (e) => {
        e.preventDefault();
        if (!form.reportValidity()) return;
        const dryRun = $("sendModeTest").checked;
        if (state.vault && state.vault.dry_run && !dryRun) {
            const ok = await confirmAction({
                title: "Switch to live sending?",
                message: "From now on, emails will be delivered to real recipients.",
                confirmLabel: "Go live",
                variant: "primary",
                icon: "bi-lightning-charge",
            });
            if (!ok) return;
        }
        const btn = $("saveSmtpBtn");
        setLoading(btn, true, "Saving…");
        try {
            const payload = {
                host: $("smtpHost").value.trim(),
                port: Number($("smtpPort").value),
                security_mode: $("smtpSecurityMode").value,
                user: $("smtpUser").value.trim(),
                sender_name: $("smtpSenderName").value.trim(),
                dry_run: dryRun,
            };
            const appPw = $("smtpAppPassword").value;
            if (appPw !== "") payload.app_password = appPw;
            const data = await apiRequest("/api/settings/smtp", { method: "PUT", body: JSON.stringify(payload) });
            applyVaultMetadata(data.vault);
            fillSettingsForm(data.vault);
            $("smtpTestResult").classList.add("d-none");
            showToast("Email settings saved.", "success");
        } catch (err) {
            showToast(err.message, "danger");
        } finally {
            setLoading(btn, false);
        }
    });

    $("testSmtpBtn").addEventListener("click", async () => {
        const btn = $("testSmtpBtn");
        const box = $("smtpTestResult");
        setLoading(btn, true, "Testing…");
        box.classList.add("d-none");
        try {
            const data = await apiRequest("/api/settings/smtp/test", { method: "POST" });
            if (data.simulated) {
                box.className = "alert alert-info small mt-4 mb-0";
                box.innerHTML = `<i class="bi bi-info-circle me-2"></i>Test mode is on, so no real connection was made. Switch to Live and save to check your account.`;
            } else {
                box.className = "alert alert-success small mt-4 mb-0";
                box.innerHTML = `<i class="bi bi-check-circle me-2"></i>Connection successful. Your account is ready to send.`;
            }
        } catch (err) {
            box.className = "alert alert-danger small mt-4 mb-0";
            box.innerHTML = `<i class="bi bi-x-circle me-2"></i>${escapeHtml(err.message)}`;
        } finally {
            box.classList.remove("d-none");
            setLoading(btn, false);
        }
    });

    $("rotateNew").addEventListener("input", () => {
        updateStrength("rotateNew", "rotateStrength", "rotateStrengthLabel", " ");
        checkPasswordMatch("rotateNew", "rotateConfirm");
    });
    $("rotateConfirm").addEventListener("input", () => checkPasswordMatch("rotateNew", "rotateConfirm"));

    $("rotateForm").addEventListener("submit", async (e) => {
        e.preventDefault();
        if (!checkPasswordMatch("rotateNew", "rotateConfirm")) {
            $("rotateConfirm").focus();
            return;
        }
        const btn = $("rotateBtn");
        setLoading(btn, true, "Updating…");
        try {
            const data = await apiRequest("/api/auth/rotate", {
                method: "POST",
                body: JSON.stringify({
                    current_passphrase: $("rotateCurrent").value,
                    new_passphrase: $("rotateNew").value,
                    confirm_passphrase: $("rotateConfirm").value,
                }),
            });
            $("rotateForm").reset();
            updateStrength("rotateNew", "rotateStrength", "rotateStrengthLabel", " ");
            applyVaultMetadata(data.vault);
            showToast("Password updated. Use your new password next time you sign in.", "success");
        } catch (err) {
            showToast(err.message, "danger");
        } finally {
            setLoading(btn, false);
        }
    });
}

document.addEventListener("DOMContentLoaded", () => {
    applyThemeIcons();
    bindPasswordToggles();
    bindAuthEvents();
    bindShellEvents();
    bindComposeEvents();
    bindBulkEvents();
    bindJobEvents();
    bindTemplateEvents();
    bindHistoryEvents();
    bindSettingsEvents();
    renderAttachments();
    updateComposeCharCount();
    updateBulkSummary();
    renderCampaignStatus({ running: false, total: 0, processed: 0, succeeded: 0, failed: 0 });
    checkAuthStatus();
});
