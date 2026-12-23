(() => {
  "use strict";

  const state = {
    currentView: "dashboard",
    bucket: "hour",
    historyPage: 1,
    historyPerPage: 20,
    accessPage: 1,
    accessPerPage: 25,
    alertsPage: 1,
    livePaused: false,
    liveEvents: [],
    lastAlertId: 0,
    timelineChart: null,
    typeChart: null,
    accessUserChart: null,
    accessTypeChart: null,
    eventSource: null,
    sseConnected: false,
    pollTimer: null,
    monitorRunning: false,
    watchPath: "",
    osAuditAvailable: false,
    loadedConfig: null,
    kpiValues: {},
    tagInputs: {},
  };

  /* -------------------- Safe DOM & Formatting Helpers -------------------- */
  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearEl(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function cssVar(name) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  }

  function prefersReducedMotion() {
    return window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  }

  function getUtcOffsetLabel() {
    const offsetMin = -new Date().getTimezoneOffset();
    const sign = offsetMin >= 0 ? "+" : "-";
    const abs = Math.abs(offsetMin);
    const hh = Math.floor(abs / 60);
    const mm = abs % 60;
    return mm === 0 ? `UTC${sign}${hh}` : `UTC${sign}${hh}:${String(mm).padStart(2, "0")}`;
  }

  function initTimeHeaders() {
    const tz = getUtcOffsetLabel();
    document.querySelectorAll(".th-local-time").forEach((th) => {
      const base = th.textContent.startsWith("Last") ? "Last Seen" : "Time";
      th.textContent = `${base} (${tz})`;
    });
  }

  function fmtUtcNoMicros(isoStr) {
    if (!isoStr) return "-";
    return isoStr.replace("T", " ").replace(/\.\d+Z$/, "").replace(/Z$/, "") + " UTC";
  }

  function fmtLocalTime(isoStr) {
    if (!isoStr) return "-";
    const d = new Date(isoStr);
    if (Number.isNaN(d.getTime())) return fmtUtcNoMicros(isoStr);
    return new Intl.DateTimeFormat(undefined, {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    }).format(d);
  }

  function makeRelativePath(fullPath) {
    if (!fullPath) return "";
    const raw = String(fullPath);
    const base = String(state.watchPath || "").replace(/[\\/]+$/, "");
    if (base && raw.toLowerCase().startsWith(base.toLowerCase())) {
      const rest = raw.slice(base.length).replace(/^[\\/]+/, "");
      return rest || ".";
    }
    return raw;
  }

  function truncateMiddle(str, maxLen = 40) {
    const s = String(str || "");
    if (s.length <= maxLen) return s;
    const keep = Math.floor((maxLen - 3) / 2);
    return `${s.slice(0, keep)}...${s.slice(s.length - keep)}`;
  }

  function makeTimeCell(isoStr) {
    const td = el("td", "mono nowrap");
    td.textContent = fmtLocalTime(isoStr);
    td.title = fmtUtcNoMicros(isoStr);
    return td;
  }

  function makePathCell(rawPath, emptyFallback = "-") {
    const td = el("td");
    if (!rawPath) {
      td.className = "muted";
      td.textContent = emptyFallback;
      return td;
    }
    const rel = makeRelativePath(rawPath);
    const wrap = el("div", "path-cell");
    const span = el("span", "path-text", truncateMiddle(rel, 40));
    span.title = rawPath;

    const copyBtn = el("button", "copy-btn", "Copy");
    copyBtn.type = "button";
    copyBtn.setAttribute("aria-label", `Copy full path ${rawPath}`);
    copyBtn.addEventListener("click", async () => {
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(rawPath);
          copyBtn.textContent = "Copied";
          setTimeout(() => { copyBtn.textContent = "Copy"; }, 1200);
        }
      } catch (_) {
        copyBtn.textContent = "Fail";
        setTimeout(() => { copyBtn.textContent = "Copy"; }, 1200);
      }
    });

    wrap.append(span, copyBtn);
    td.appendChild(wrap);
    return td;
  }

  function makeSourceBadge(src) {
    const isAudit = src === "os_audit";
    return el("span", `badge ${isAudit ? "badge-os_audit" : "badge-fs_change"}`, isAudit ? "OS AUDIT" : "FS CHANGE");
  }

  const TYPE_META = {
    created: { cls: "badge-type-created", icon: "+", label: "created" },
    modified: { cls: "badge-type-modified", icon: "~", label: "modified" },
    deleted: { cls: "badge-type-deleted", icon: "-", label: "deleted" },
    moved: { cls: "badge-type-moved", icon: "→", label: "renamed" },
    accessed: { cls: "badge-type-accessed", icon: "◎", label: "accessed" },
  };

  function makeTypeBadge(eventType) {
    const norm = String(eventType || "modified").toLowerCase();
    const meta = TYPE_META[norm] || { cls: "badge-info", icon: "•", label: norm };
    const badge = el("span", `badge ${meta.cls}`);
    const ico = el("span", null, meta.icon);
    ico.setAttribute("aria-hidden", "true");
    badge.append(ico, el("span", null, meta.label));
    return badge;
  }

  const SEVERITY_SYMBOLS = {
    info: "i",
    low: "v",
    medium: "!",
    high: "▲",
    critical: "✕",
  };

  function makeSeverityCell(sev) {
    const td = el("td", "nowrap");
    const norm = Object.prototype.hasOwnProperty.call(SEVERITY_SYMBOLS, sev) ? sev : "info";
    const badge = el("span", `badge badge-${norm}`);
    const icon = el("span", null, SEVERITY_SYMBOLS[norm]);
    icon.setAttribute("aria-hidden", "true");
    badge.append(icon, el("span", null, norm));
    td.appendChild(badge);

    if (norm === "medium" || norm === "high" || norm === "critical") {
      const space = document.createTextNode(" ");
      const hint = el("button", "link-hint-btn", "View Alert");
      hint.type = "button";
      hint.title = "Elevated by an alert rule — open Alerts view";
      hint.addEventListener("click", () => switchView("alerts"));
      td.append(space, hint);
    }
    return td;
  }

  function makeSeverityBadge(sev) {
    const norm = Object.prototype.hasOwnProperty.call(SEVERITY_SYMBOLS, sev) ? sev : "info";
    const badge = el("span", `badge badge-${norm}`);
    const icon = el("span", null, SEVERITY_SYMBOLS[norm]);
    icon.setAttribute("aria-hidden", "true");
    badge.append(icon, el("span", null, norm));
    return badge;
  }

  /* -------------------- Table States -------------------- */
  function renderTableSkeleton(tbody, cols, rows = 5) {
    clearEl(tbody);
    for (let r = 0; r < rows; r += 1) {
      const tr = el("tr");
      for (let c = 0; c < cols; c += 1) {
        const td = el("td");
        td.appendChild(el("div", "skeleton-line"));
        tr.appendChild(td);
      }
      tbody.appendChild(tr);
    }
  }

  function renderEmptyRow(tbody, cols, message) {
    clearEl(tbody);
    const tr = el("tr");
    const td = el("td", "empty-cell", message);
    td.colSpan = cols;
    tr.appendChild(td);
    tbody.appendChild(tr);
  }

  function renderErrorRow(tbody, cols, message, onRetry) {
    clearEl(tbody);
    const tr = el("tr");
    const td = el("td", "empty-cell");
    td.colSpan = cols;
    const msg = el("span", null, `${message} `);
    const retry = el("button", "btn btn-secondary btn-sm", "Retry");
    retry.type = "button";
    retry.addEventListener("click", onRetry);
    td.append(msg, retry);
    tr.appendChild(td);
    tbody.appendChild(tr);
  }

  /* -------------------- Banners & API Fetch -------------------- */
  function showError(msg) {
    const banner = document.getElementById("global-error-banner");
    const textEl = document.getElementById("global-error-text");
    if (!msg) {
      banner.classList.add("hidden");
      textEl.textContent = "";
      return;
    }
    textEl.textContent = msg;
    banner.classList.remove("hidden");
  }

  function setBackendUnreachable(unreachable) {
    document.getElementById("backend-unreachable-banner").classList.toggle("hidden", !unreachable);
  }

  function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  async function apiFetch(url, options = {}) {
    let res;
    const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
    const method = String(options.method || "GET").toUpperCase();
    if (["POST", "PUT", "DELETE", "PATCH"].includes(method)) {
      const tok = getCsrfToken();
      if (tok) headers["X-CSRF-Token"] = tok;
    }
    try {
      res = await fetch(url, {
        ...options,
        headers,
      });
    } catch (_) {
      setBackendUnreachable(true);
      throw new Error("Backend unreachable");
    }
    setBackendUnreachable(false);

    const text = await res.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch (_) {
      data = { error: text || `HTTP ${res.status}` };
    }
    if (!res.ok) {
      throw new Error(data.error || `Request failed (${res.status})`);
    }
    return data;
  }

  /* -------------------- Stream Badge State -------------------- */
  function syncStreamBadge() {
    const targets = [
      document.getElementById("stream-indicator"),
      document.getElementById("live-stream-badge"),
    ].filter(Boolean);

    let text = "Disconnected";
    let cls = "badge badge-high";
    if (state.sseConnected && state.monitorRunning) {
      text = "Live";
      cls = "badge badge-low";
    } else if (state.sseConnected) {
      text = "Idle";
      cls = "badge badge-info";
    }
    targets.forEach((node) => {
      node.textContent = text;
      node.className = cls;
    });
  }

  /* -------------------- Theme & Sidebar -------------------- */
  function syncThemeIcons(theme) {
    document.getElementById("theme-icon-sun").classList.toggle("hidden", theme !== "light");
    document.getElementById("theme-icon-moon").classList.toggle("hidden", theme === "light");
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    try { localStorage.setItem("fileguard-theme", theme); } catch (_) {}
    syncThemeIcons(theme);
    if (state.timelineChart || state.typeChart || state.accessUserChart || state.accessTypeChart) {
      loadStats();
      loadAccessStats();
    }
  }

  function initTheme() {
    const current = document.documentElement.getAttribute("data-theme") || "dark";
    syncThemeIcons(current);
    document.getElementById("theme-toggle-btn").addEventListener("click", () => {
      const active = document.documentElement.getAttribute("data-theme");
      applyTheme(active === "dark" ? "light" : "dark");
    });
  }

  function initSidebar() {
    const sidebar = document.getElementById("sidebar");
    const backdrop = document.getElementById("sidebar-backdrop");
    const menuBtn = document.getElementById("mobile-menu-btn");
    const collapseBtn = document.getElementById("sidebar-collapse-btn");

    const savedCollapsed = localStorage.getItem("fileguard-sidebar-collapsed") === "true";
    if (savedCollapsed) {
      sidebar.classList.add("collapsed");
      collapseBtn.setAttribute("aria-expanded", "false");
    }

    collapseBtn.addEventListener("click", () => {
      const next = !sidebar.classList.contains("collapsed");
      sidebar.classList.toggle("collapsed", next);
      collapseBtn.setAttribute("aria-expanded", String(!next));
      try { localStorage.setItem("fileguard-sidebar-collapsed", String(next)); } catch (_) {}
    });

    function setMobileOpen(open) {
      sidebar.classList.toggle("open", open);
      backdrop.classList.toggle("hidden", !open);
      menuBtn.setAttribute("aria-expanded", String(open));
    }

    menuBtn.addEventListener("click", () => setMobileOpen(true));
    document.getElementById("sidebar-close-btn").addEventListener("click", () => setMobileOpen(false));
    backdrop.addEventListener("click", () => setMobileOpen(false));
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") setMobileOpen(false);
    });

    state.closeMobileSidebar = () => setMobileOpen(false);
  }

  function syncAuditBannerVisibility() {
    const fullView = state.currentView === "dashboard" || state.currentView === "settings";
    document.getElementById("os-audit-banner").classList.toggle("hidden", !fullView);
    document.getElementById("topbar-audit-chip").classList.toggle("hidden", fullView);
  }

  const VIEW_TITLES = {
    dashboard: "Security Overview",
    live: "Live Event Stream",
    "access-logs": "User Access Logs",
    history: "Event History",
    alerts: "Security Alerts",
    settings: "Settings & Rules",
  };

  function switchView(view) {
    state.currentView = view;
    document.getElementById("page-title").textContent = VIEW_TITLES[view] || "Dashboard";
    syncAuditBannerVisibility();

    document.querySelectorAll(".nav-item").forEach((btn) => {
      const active = btn.dataset.view === view;
      btn.classList.toggle("active", active);
      if (active) btn.setAttribute("aria-current", "page");
      else btn.removeAttribute("aria-current");
    });

    document.querySelectorAll(".view-section").forEach((sec) => {
      const match = sec.id === `view-${view}`;
      sec.classList.toggle("hidden", !match);
      sec.classList.toggle("active", match);
    });

    if (state.closeMobileSidebar) state.closeMobileSidebar();

    if (view === "dashboard") {
      loadStats();
      loadAccessStats();
      loadRecentEvents();
    } else if (view === "live") {
      renderLiveTable();
    } else if (view === "access-logs") {
      loadAccessLogs();
    } else if (view === "history") {
      loadHistory();
    } else if (view === "alerts") {
      loadAlerts();
    } else if (view === "settings") {
      loadConfig();
    }
  }

  /* -------------------- Toasts -------------------- */
  function showToast(alertItem) {
    const container = document.getElementById("toast-container");
    const sev = alertItem.severity || "medium";
    const toast = el("div", `toast toast-${sev}`);
    toast.setAttribute("role", "status");

    const body = el("div");
    body.append(
      el("div", "toast-title", `[${sev.toUpperCase()}] ${alertItem.rule_name || "alert"}`),
      el("div", null, alertItem.message || "")
    );

    const closeBtn = el("button", "toast-close", "×");
    closeBtn.type = "button";
    closeBtn.setAttribute("aria-label", "Dismiss notification");
    closeBtn.addEventListener("click", () => toast.remove());

    toast.append(body, closeBtn);
    container.prepend(toast);
    while (container.children.length > 4) {
      container.lastChild.remove();
    }
    setTimeout(() => {
      if (toast.isConnected) toast.remove();
    }, 6500);
  }

  /* -------------------- Status & Under-the-Hood -------------------- */
  function detectWatchdogBackend(platformName) {
    const p = (platformName || "").toLowerCase();
    if (p.includes("win")) return "ReadDirectoryChangesW (Win32)";
    if (p.includes("linux")) return "inotify (Linux kernel)";
    if (p.includes("darwin") || p.includes("mac")) return "FSEvents (macOS)";
    return "Watchdog Native Observer";
  }

  function updateStatusUI(data) {
    state.watchPath = data.watch_path || "";
    const watchEl = document.getElementById("topbar-watch-path");
    watchEl.textContent = state.watchPath || "-";
    watchEl.title = state.watchPath || "-";

    const pill = document.getElementById("monitor-status-pill");
    const statusText = document.getElementById("monitor-status-text");
    const sideBox = document.getElementById("sidebar-status-box");
    const sideText = document.getElementById("sidebar-status-text");
    const btn = document.getElementById("toggle-monitor-btn");

    state.monitorRunning = Boolean(data.running);
    syncStreamBadge();

    [pill, sideBox].forEach((node) => {
      node.classList.remove("status-running", "status-stopped", "status-external");
    });

    if (data.running) {
      pill.classList.add("status-running");
      sideBox.classList.add("status-running");
      statusText.textContent = "Watchdog: Running";
      sideText.textContent = "Running";
      btn.textContent = "Stop Monitor";
      btn.className = "btn btn-danger";
      btn.disabled = false;
    } else if (data.external_monitor) {
      pill.classList.add("status-external");
      sideBox.classList.add("status-external");
      statusText.textContent = `Watchdog: CLI (PID ${data.external_monitor.pid})`;
      sideText.textContent = "CLI Active";
      btn.textContent = "External CLI Active";
      btn.className = "btn btn-secondary";
      btn.disabled = true;
    } else {
      pill.classList.add("status-stopped");
      sideBox.classList.add("status-stopped");
      statusText.textContent = `Watchdog: ${data.watchdog_status || "Stopped"}`;
      sideText.textContent = "Stopped";
      btn.textContent = "Start Monitor";
      btn.className = "btn btn-primary";
      btn.disabled = false;
    }

    const auditBanner = document.getElementById("os-audit-banner");
    const auditText = document.getElementById("os-audit-text");
    const auditChip = document.getElementById("topbar-audit-chip");
    const settingsAuditReason = document.getElementById("settings-audit-reason");
    const settingsAuditBadge = document.getElementById("settings-audit-badge");
    const gapBanner = document.getElementById("audit-gap-banner");
    const gapText = document.getElementById("audit-gap-text");
    const audit = data.os_audit || {};
    state.osAuditAvailable = Boolean(audit.available);

    document.getElementById("hood-backend").textContent = detectWatchdogBackend(audit.platform || navigator.platform);
    document.getElementById("hood-scope").textContent = data.recursive ? "Recursive" : "Top-level only";

    const auditStateLabel = audit.state_label || (audit.running ? "Running" : "Stopped");
    const sacl = audit.sacl || null;
    const missingSacl = sacl && sacl.is_ntfs && !sacl.has_sacl;
    const saclWarn = missingSacl ? " — Warning: Monitored folder has no SACL configured." : "";

    if (audit.available) {
      auditBanner.className = missingSacl ? "audit-banner audit-unavailable" : "audit-banner audit-available";
      auditText.textContent = `Windows Audit: ${auditStateLabel} (${audit.backend})${saclWarn}`;
      auditChip.className = missingSacl ? "audit-chip" : "audit-chip available";
      auditChip.textContent = `Audit: ${auditStateLabel}`;
      auditChip.title = `${audit.reason || auditStateLabel}${saclWarn}`;
      settingsAuditReason.textContent = `${auditStateLabel}: ${audit.reason || "ready"}${saclWarn}`;
      settingsAuditBadge.className = audit.running && !missingSacl ? "badge badge-low" : "badge badge-medium";
      settingsAuditBadge.textContent = auditStateLabel;
    } else {
      const reason = audit.reason || "insufficient privileges";
      auditBanner.className = "audit-banner audit-unavailable";
      auditText.textContent = `Windows Audit: ${auditStateLabel} (${reason})`;
      auditChip.className = "audit-chip";
      auditChip.textContent = `Audit: ${auditStateLabel}`;
      auditChip.title = reason;
      settingsAuditReason.textContent = `${auditStateLabel}: ${reason}`;
      settingsAuditBadge.className = "badge badge-medium";
      settingsAuditBadge.textContent = auditStateLabel;
    }

    const gapMsgs = [];
    if (audit.gap_detected && audit.gap_message) gapMsgs.push(audit.gap_message);
    if (audit.log_size_warning) gapMsgs.push(audit.log_size_warning);
    if (gapMsgs.length) {
      gapText.textContent = gapMsgs.join(" ");
      gapBanner.classList.remove("hidden");
    } else {
      gapBanner.classList.add("hidden");
    }
    syncAuditBannerVisibility();

    // Disable OS audit options in Settings while auditing is unavailable
    const optEnabled = document.getElementById("cfg-audit-enabled");
    const optActor = document.getElementById("cfg-audit-actor");
    optEnabled.disabled = !state.osAuditAvailable;
    optActor.disabled = !state.osAuditAvailable;
    document.getElementById("audit-opt-enabled-wrap").classList.toggle("disabled", !state.osAuditAvailable);
    document.getElementById("audit-opt-actor-wrap").classList.toggle("disabled", !state.osAuditAvailable);
  }

  async function loadStatus() {
    try {
      const data = await apiFetch("/api/status");
      showError(data.last_error || "");
      updateStatusUI(data);
    } catch (err) {
      if (err.message !== "Backend unreachable") showError(err.message);
    }
  }

  async function toggleMonitor() {
    const btn = document.getElementById("toggle-monitor-btn");
    btn.disabled = true;
    try {
      showError("");
      if (state.monitorRunning) {
        await apiFetch("/api/stop", { method: "POST" });
      } else {
        await apiFetch("/api/start", { method: "POST", body: JSON.stringify({}) });
      }
      await loadStatus();
    } catch (err) {
      showError(err.message);
    } finally {
      btn.disabled = false;
    }
  }

  /* -------------------- KPIs, Sparklines & Charts -------------------- */
  function animateCount(node, targetVal) {
    const id = node.id;
    const startVal = state.kpiValues[id] ?? 0;
    const endVal = Number(targetVal) || 0;
    state.kpiValues[id] = endVal;

    if (prefersReducedMotion() || startVal === endVal) {
      node.textContent = String(endVal);
      return;
    }
    const duration = 320;
    const startTime = performance.now();
    function step(now) {
      const progress = Math.min(1, (now - startTime) / duration);
      node.textContent = String(Math.round(startVal + (endVal - startVal) * progress));
      if (progress < 1) requestAnimationFrame(step);
    }
    requestAnimationFrame(step);
  }

  function renderSparkline(svgEl, timeline) {
    clearEl(svgEl);
    const counts = (timeline || []).map((t) => Number(t.count) || 0);
    if (counts.length < 2) return;
    const maxVal = Math.max(1, ...counts);
    const pts = counts.map((v, i) => {
      const x = (i / (counts.length - 1)) * 120;
      const y = 23 - (v / maxVal) * 19;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    });
    const poly = document.createElementNS("http://www.w3.org/2000/svg", "polyline");
    poly.setAttribute("fill", "none");
    poly.setAttribute("stroke", cssVar("--accent") || "#22d3ee");
    poly.setAttribute("stroke-width", "2");
    poly.setAttribute("points", pts.join(" "));
    svgEl.appendChild(poly);
  }

  function buildContinuousTimeline(rawTimeline, bucketMode) {
    const map = new Map();
    (rawTimeline || []).forEach((item) => {
      map.set(item.bucket, Number(item.count) || 0);
    });

    const now = new Date();
    const out = [];
    if (bucketMode === "day") {
      for (let i = 6; i >= 0; i -= 1) {
        const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - i));
        const key = d.toISOString().slice(0, 10);
        const label = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric" }).format(d);
        out.push({ label, count: map.get(key) || 0 });
      }
    } else {
      for (let i = 11; i >= 0; i -= 1) {
        const d = new Date(now.getTime() - i * 3600 * 1000);
        const key = d.toISOString().slice(0, 13) + ":00Z";
        const label = new Intl.DateTimeFormat(undefined, {
          month: "short",
          day: "numeric",
          hour: "numeric",
        }).format(d);
        out.push({ label, count: map.get(key) || 0 });
      }
    }
    return out;
  }

  function countTodayEvents(rawTimeline, bucketMode) {
    const todayUtc = new Date().toISOString().slice(0, 10);
    return (rawTimeline || []).reduce((sum, item) => {
      const key = String(item.bucket || "");
      if (bucketMode === "day" ? key === todayUtc : key.startsWith(todayUtc)) {
        return sum + (Number(item.count) || 0);
      }
      return sum;
    }, 0);
  }

  function renderCharts(stats) {
    const timelineEmpty = document.getElementById("timeline-empty");
    const typeEmpty = document.getElementById("type-empty");
    const totalEvents = Number(stats.total_events) || 0;
    const typeEntries = Object.entries(stats.counts_by_type || {});

    timelineEmpty.classList.toggle("hidden", totalEvents > 0);
    typeEmpty.classList.toggle("hidden", typeEntries.length > 0);

    if (typeof Chart === "undefined") return;
    const gridColor = cssVar("--chart-grid");
    const textColor = cssVar("--chart-text");
    const barColor = cssVar("--chart-bar");

    const filled = buildContinuousTimeline(stats.timeline, state.bucket);
    const tlCtx = document.getElementById("timeline-chart").getContext("2d");
    if (state.timelineChart) state.timelineChart.destroy();
    if (totalEvents > 0) {
      state.timelineChart = new Chart(tlCtx, {
        type: "bar",
        data: {
          labels: filled.map((t) => t.label),
          datasets: [{
            label: "Events",
            data: filled.map((t) => t.count),
            backgroundColor: barColor,
            borderRadius: 4,
            maxBarThickness: 28,
          }],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { display: false } },
          scales: {
            x: { ticks: { color: textColor, maxRotation: 35 }, grid: { color: gridColor } },
            y: { beginAtZero: true, ticks: { color: textColor, precision: 0 }, grid: { color: gridColor } },
          },
        },
      });
    } else {
      state.timelineChart = null;
    }

    const typeColors = {
      created: cssVar("--ev-created"),
      modified: cssVar("--ev-modified"),
      deleted: cssVar("--ev-deleted"),
      moved: cssVar("--ev-moved"),
      accessed: cssVar("--ev-accessed"),
    };

    const donutCenterPlugin = {
      id: "donutCenterTotal",
      afterDraw(chart) {
        const { ctx, chartArea } = chart;
        if (!chartArea) return;
        const cx = (chartArea.left + chartArea.right) / 2;
        const cy = (chartArea.top + chartArea.bottom) / 2;
        ctx.save();
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillStyle = cssVar("--text");
        ctx.font = "700 20px system-ui, sans-serif";
        ctx.fillText(String(totalEvents), cx, cy - 8);
        ctx.fillStyle = cssVar("--text-muted");
        ctx.font = "600 11px system-ui, sans-serif";
        ctx.fillText("TOTAL", cx, cy + 12);
        ctx.restore();
      },
    };

    const typeCtx = document.getElementById("type-chart").getContext("2d");
    if (state.typeChart) state.typeChart.destroy();
    if (typeEntries.length > 0) {
      state.typeChart = new Chart(typeCtx, {
        type: "doughnut",
        data: {
          labels: typeEntries.map(([k]) => (k === "moved" ? "renamed" : k)),
          datasets: [{
            data: typeEntries.map(([, v]) => v),
            backgroundColor: typeEntries.map(([k]) => typeColors[k] || barColor),
            borderWidth: 0,
          }],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          cutout: "66%",
          plugins: { legend: { position: "bottom", labels: { color: textColor } } },
        },
        plugins: [donutCenterPlugin],
      });
    } else {
      state.typeChart = null;
    }
  }

  async function loadStats() {
    const topBody = document.getElementById("top-paths-tbody");
    try {
      const stats = await apiFetch(`/api/stats?bucket=${encodeURIComponent(state.bucket)}`);
      const byType = stats.counts_by_type || {};
      const bySource = stats.counts_by_source || {};
      const topPaths = stats.top_paths || [];

      animateCount(document.getElementById("kpi-total-events"), stats.total_events || 0);
      animateCount(document.getElementById("kpi-today"), countTodayEvents(stats.timeline, state.bucket));
      animateCount(document.getElementById("kpi-created"), byType.created || 0);
      animateCount(document.getElementById("kpi-modified"), byType.modified || 0);
      animateCount(document.getElementById("kpi-deleted"), byType.deleted || 0);
      animateCount(document.getElementById("kpi-moved"), byType.moved || 0);
      animateCount(document.getElementById("kpi-open-alerts"), stats.unacknowledged_alerts || 0);

      document.getElementById("kpi-source-sub").textContent =
        `FS: ${bySource.fs_change || 0} | OS Audit: ${bySource.os_audit || 0}`;
      document.getElementById("kpi-total-alerts").textContent = `${stats.total_alerts || 0} total triggered`;

      const topPathEl = document.getElementById("kpi-top-path");
      const topPathSub = document.getElementById("kpi-top-path-sub");
      if (topPaths.length > 0) {
        const rel = makeRelativePath(topPaths[0].path);
        topPathEl.textContent = truncateMiddle(rel, 20);
        topPathEl.title = topPaths[0].path;
        topPathSub.textContent = `${topPaths[0].count} events`;
      } else {
        topPathEl.textContent = "-";
        topPathEl.title = "-";
        topPathSub.textContent = "0 events";
      }

      renderSparkline(document.getElementById("spark-total"), stats.timeline);

      const openAlerts = stats.unacknowledged_alerts || 0;
      const badge = document.getElementById("nav-alert-badge");
      badge.textContent = String(openAlerts);
      badge.classList.toggle("hidden", openAlerts <= 0);

      if (!topPaths.length) {
        renderEmptyRow(topBody, 3, "No activity recorded yet.");
      } else {
        clearEl(topBody);
        topPaths.forEach((item) => {
          const tr = el("tr");
          const hitsTd = el("td", "nowrap");
          hitsTd.appendChild(el("strong", null, item.count));
          tr.append(makePathCell(item.path), hitsTd, makeTimeCell(item.last_seen));
          topBody.appendChild(tr);
        });
      }

      renderCharts(stats);
    } catch (err) {
      renderErrorRow(topBody, 3, err.message, loadStats);
    }
  }

  /* -------------------- Windows Access Stats & Charts -------------------- */
  function getLocalTodayUtcStart() {
    const now = new Date();
    const localMidnight = new Date(now.getFullYear(), now.getMonth(), now.getDate(), 0, 0, 0, 0);
    return localMidnight.toISOString();
  }

  function renderAccessCharts(stats) {
    const userEmpty = document.getElementById("access-user-empty");
    const typeEmpty = document.getElementById("access-type-empty");
    const byUser = stats.by_user || [];
    const byType = stats.counts_by_access_type || {};
    const typeEntries = Object.entries(byType);

    userEmpty.classList.toggle("hidden", byUser.length > 0);
    typeEmpty.classList.toggle("hidden", typeEntries.length > 0);

    if (typeof Chart === "undefined") return;
    const gridColor = cssVar("--chart-grid");
    const textColor = cssVar("--chart-text");
    const barColor = cssVar("--chart-bar");

    const uCtx = document.getElementById("access-user-chart").getContext("2d");
    if (state.accessUserChart) state.accessUserChart.destroy();
    if (byUser.length > 0) {
      state.accessUserChart = new Chart(uCtx, {
        type: "bar",
        data: {
          labels: byUser.map((u) => u.username),
          datasets: [{
            label: "Accesses",
            data: byUser.map((u) => u.count),
            backgroundColor: barColor,
            borderRadius: 4,
            maxBarThickness: 28,
          }],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { display: false } },
          scales: {
            x: { ticks: { color: textColor }, grid: { color: gridColor } },
            y: { beginAtZero: true, ticks: { color: textColor, precision: 0 }, grid: { color: gridColor } },
          },
        },
      });
    } else {
      state.accessUserChart = null;
    }

    const accessColors = {
      Read: cssVar("--ev-moved"),
      Write: cssVar("--ev-modified"),
      Delete: cssVar("--ev-deleted"),
      Other: cssVar("--ev-accessed"),
    };
    const tCtx = document.getElementById("access-type-chart").getContext("2d");
    if (state.accessTypeChart) state.accessTypeChart.destroy();
    if (typeEntries.length > 0) {
      state.accessTypeChart = new Chart(tCtx, {
        type: "doughnut",
        data: {
          labels: typeEntries.map(([k]) => k),
          datasets: [{
            data: typeEntries.map(([, v]) => v),
            backgroundColor: typeEntries.map(([k]) => accessColors[k] || barColor),
            borderWidth: 0,
          }],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          cutout: "62%",
          plugins: { legend: { position: "bottom", labels: { color: textColor } } },
        },
      });
    } else {
      state.accessTypeChart = null;
    }
  }

  async function loadAccessStats() {
    try {
      const q = encodeURIComponent(getLocalTodayUtcStart());
      const stats = await apiFetch(`/api/access-stats?today_utc_start=${q}`);
      animateCount(document.getElementById("acc-kpi-total"), stats.total_accesses || 0);
      animateCount(document.getElementById("acc-kpi-users"), stats.unique_users || 0);
      animateCount(document.getElementById("acc-kpi-today"), stats.files_accessed_today || 0);
      animateCount(document.getElementById("acc-kpi-reads"), stats.read_operations || 0);
      animateCount(document.getElementById("acc-kpi-writes"), stats.write_operations || 0);
      animateCount(document.getElementById("acc-kpi-alerts"), stats.suspicious_access_attempts || 0);

      const topFile = stats.most_accessed_file;
      const topFileEl = document.getElementById("acc-kpi-top-file");
      const topFileSub = document.getElementById("acc-kpi-top-file-sub");
      if (topFile) {
        topFileEl.textContent = truncateMiddle(topFile.file_name, 20);
        topFileEl.title = topFile.full_path;
        topFileSub.textContent = `${topFile.count} accesses`;
      } else {
        topFileEl.textContent = "-";
        topFileEl.title = "-";
        topFileSub.textContent = "0 accesses";
      }

      const topUser = stats.most_active_user;
      const topUserEl = document.getElementById("acc-kpi-top-user");
      const topUserSub = document.getElementById("acc-kpi-top-user-sub");
      if (topUser) {
        const acct = topUser.domain && topUser.domain !== "Not available"
          ? `${topUser.domain}\\${topUser.username}`
          : topUser.username;
        topUserEl.textContent = truncateMiddle(acct, 22);
        topUserEl.title = acct;
        topUserSub.textContent = `${topUser.count} accesses`;
      } else {
        topUserEl.textContent = "-";
        topUserEl.title = "-";
        topUserSub.textContent = "0 accesses";
      }

      renderAccessCharts(stats);
    } catch (_) {}
  }

  /* -------------------- User Access Logs View -------------------- */
  function buildAccessQuery(includePaging = true) {
    const params = new URLSearchParams();
    if (includePaging) {
      params.set("page", String(state.accessPage));
      params.set("per_page", String(state.accessPerPage));
    }
    const user = document.getElementById("acc-filter-user").value.trim();
    const file = document.getElementById("acc-filter-file").value.trim();
    const atype = document.getElementById("acc-filter-type").value;
    const since = document.getElementById("acc-filter-since").value;
    const until = document.getElementById("acc-filter-until").value;
    const hideBg = document.getElementById("acc-hide-bg").checked;
    if (user) params.set("username", user);
    if (file) params.set("file_name", file);
    if (atype) params.set("access_type", atype);
    if (since) params.set("since", since);
    if (until) params.set("until", until);
    params.set("hide_background", hideBg ? "true" : "false");
    return params.toString();
  }

  function makeAccessTypeBadge(accessType, confirmedDelete) {
    const clsMap = {
      Read: "badge-type-moved",
      Write: "badge-type-modified",
      Delete: "badge-type-deleted",
      Other: "badge-info",
    };
    const label = accessType === "Delete" && confirmedDelete ? "Delete (Confirmed)" : accessType;
    return el("span", `badge ${clsMap[accessType] || "badge-info"}`, label);
  }

  async function openAccessDetail(accessId) {
    const panel = document.getElementById("access-detail-panel");
    const fieldsBox = document.getElementById("acc-detail-fields");
    const rawTbody = document.getElementById("acc-raw-tbody");
    panel.classList.remove("hidden");
    clearEl(fieldsBox);
    renderTableSkeleton(rawTbody, 7, 3);

    try {
      const d = await apiFetch(`/api/access-logs/${encodeURIComponent(accessId)}`);
      const pairs = [
        ["Event ID", d.primary_event_id],
        ["Username", d.domain && d.domain !== "Not available" ? `${d.domain}\\${d.username}` : d.username],
        ["User SID", d.user_sid],
        ["Logon ID", d.logon_id],
        ["Object Type", d.object_type],
        ["Full Path", d.full_path],
        ["Handle ID", d.handle_id],
        ["Decoded Rights", d.access_mask_decoded],
        ["Process", d.process_name],
        ["Process ID", d.process_id !== null && d.process_id !== undefined ? String(d.process_id) : "Not available"],
        ["Result", d.result],
        ["Confirmed Delete", d.confirmed_delete ? "Yes (4660 / Watchdog)" : "No"],
        ["Local Time", fmtLocalTime(d.timestamp_utc)],
        ["UTC Time", fmtUtcNoMicros(d.timestamp_utc)],
      ];
      pairs.forEach(([k, v]) => {
        const box = el("div", "hood-item");
        box.append(el("span", "kpi-label", k), el("strong", "mono", v || "Not available"));
        fieldsBox.appendChild(box);
      });

      const raw = d.raw_events || [];
      if (!raw.length) {
        renderEmptyRow(rawTbody, 7, "No raw events linked.");
      } else {
        clearEl(rawTbody);
        raw.forEach((rv) => {
          const tr = el("tr");
          tr.append(
            el("td", "mono nowrap", rv.event_record_id),
            el("td", "mono nowrap", rv.event_id),
            el("td", "mono nowrap", fmtUtcNoMicros(rv.timestamp_utc)),
            el("td", "mono nowrap", rv.handle_id),
            el("td", "mono nowrap", rv.access_mask_raw),
            el("td", "mono", rv.access_mask_decoded),
            el("td", "nowrap", rv.result)
          );
          rawTbody.appendChild(tr);
        });
      }
      panel.scrollIntoView({ behavior: "smooth", block: "nearest" });
    } catch (err) {
      renderErrorRow(rawTbody, 7, err.message, () => openAccessDetail(accessId));
    }
  }

  async function loadAccessLogs() {
    const tbody = document.getElementById("access-logs-tbody");
    renderTableSkeleton(tbody, 8, 6);
    try {
      const data = await apiFetch(`/api/access-logs?${buildAccessQuery(true)}`);
      const items = data.items || [];
      if (!items.length) {
        renderEmptyRow(tbody, 8, "No Windows Security Log file accesses recorded yet.");
      } else {
        clearEl(tbody);
        items.forEach((row) => {
          const tr = el("tr", "clickable-row");
          tr.tabIndex = 0;
          tr.addEventListener("click", (e) => {
            if (e.target.closest(".copy-btn")) return;
            openAccessDetail(row.id);
          });
          tr.addEventListener("keydown", (e) => {
            if (e.key === "Enter") openAccessDetail(row.id);
          });

          const userTd = el("td", "nowrap");
          const acct = row.domain && row.domain !== "Not available"
            ? `${row.domain}\\${row.username}`
            : row.username;
          userTd.appendChild(el("strong", null, acct));

          const fileTd = el("td", "mono", row.file_name);
          const typeTd = el("td", "nowrap");
          typeTd.appendChild(makeAccessTypeBadge(row.access_type, row.confirmed_delete));

          const procTd = el("td", "mono");
          const exeName = row.process_name ? row.process_name.split(/[\\/]/).pop() : "Not available";
          procTd.textContent = exeName;
          procTd.title = row.process_name || "Not available";
          if (row.is_background_process) {
            procTd.appendChild(document.createTextNode(" "));
            procTd.appendChild(el("span", "badge badge-info", "BG"));
          }

          const resTd = el("td", "nowrap");
          resTd.appendChild(
            el("span", `badge ${row.result === "Failure" ? "badge-high" : "badge-low"}`, row.result)
          );

          const eidTd = el("td", "mono nowrap", row.primary_event_id);

          tr.append(
            userTd,
            fileTd,
            makePathCell(row.full_path),
            typeTd,
            procTd,
            makeTimeCell(row.timestamp_utc),
            resTd,
            eidTd
          );
          tbody.appendChild(tr);
        });
      }
      document.getElementById("acc-page-info").textContent =
        `Page ${data.page} of ${data.pages} (${data.total} accesses)`;
      document.getElementById("acc-prev-btn").disabled = data.page <= 1;
      document.getElementById("acc-next-btn").disabled = data.page >= data.pages;
    } catch (err) {
      renderErrorRow(tbody, 8, err.message, loadAccessLogs);
    }
  }

  /* -------------------- Recent & Live Events -------------------- */
  function buildRecentRow(ev, highlight = false) {
    const normType = String(ev.event_type || "").toLowerCase();
    const tr = el("tr", `ev-row-${normType}${highlight ? " row-new" : ""}`);
    const srcTd = el("td");
    srcTd.appendChild(makeSourceBadge(ev.event_source));
    const typeTd = el("td");
    typeTd.appendChild(makeTypeBadge(ev.event_type));
    const displayPath = ev.dest_path
      ? `${makeRelativePath(ev.src_path)} -> ${makeRelativePath(ev.dest_path)}`
      : ev.src_path;
    const pathTd = ev.dest_path ? makePathCell(ev.dest_path) : makePathCell(ev.src_path);
    if (ev.dest_path) {
      const textSpan = pathTd.querySelector(".path-text");
      if (textSpan) {
        textSpan.textContent = truncateMiddle(displayPath, 40);
        textSpan.title = `${ev.src_path} -> ${ev.dest_path}`;
      }
    }
    tr.append(makeTimeCell(ev.timestamp), srcTd, typeTd, pathTd, makeSeverityCell(ev.severity));
    return tr;
  }

  function buildLiveRow(ev, highlight = false) {
    const normType = String(ev.event_type || "").toLowerCase();
    const tr = el("tr", `ev-row-${normType}${highlight ? " row-new" : ""}`);
    const idTd = el("td", "mono nowrap", ev.id);
    const srcTd = el("td");
    srcTd.appendChild(makeSourceBadge(ev.event_source));
    const typeTd = el("td");
    typeTd.appendChild(makeTypeBadge(ev.event_type));

    const extraParts = [];
    if (ev.dest_path) extraParts.push(ev.dest_path);
    if (ev.actor_process || ev.actor_user) {
      extraParts.push(`[${ev.actor_process || "?"} / ${ev.actor_user || "?"}]`);
    }
    const extraTd = extraParts.length ? makePathCell(extraParts.join(" ")) : el("td", "muted", "-");

    tr.append(idTd, makeTimeCell(ev.timestamp), srcTd, typeTd, makeSeverityCell(ev.severity), makePathCell(ev.src_path), extraTd);
    return tr;
  }

  async function loadRecentEvents() {
    const tbody = document.getElementById("recent-events-tbody");
    try {
      const data = await apiFetch("/api/events?page=1&per_page=12");
      const items = data.items || [];
      if (!state.liveEvents.length && items.length) {
        state.liveEvents = items.slice(0, 50);
      }
      if (!items.length) {
        renderEmptyRow(tbody, 5, "Waiting for filesystem events...");
        return;
      }
      clearEl(tbody);
      items.slice(0, 12).forEach((ev) => tbody.appendChild(buildRecentRow(ev, false)));
    } catch (err) {
      renderErrorRow(tbody, 5, err.message, loadRecentEvents);
    }
  }

  function renderLiveTable() {
    const tbody = document.getElementById("live-events-tbody");
    const scrollBox = document.getElementById("live-feed-scroll");
    const prevScrollTop = scrollBox.scrollTop;

    if (!state.liveEvents.length) {
      renderEmptyRow(tbody, 7, "No live events yet. Create, edit, rename, or delete files in the watched folder.");
      return;
    }
    clearEl(tbody);
    state.liveEvents.forEach((ev, idx) => {
      tbody.appendChild(buildLiveRow(ev, idx === 0 && Boolean(ev._justArrived)));
    });
    if (prevScrollTop > 0) scrollBox.scrollTop = prevScrollTop;
  }

  /* -------------------- History & Active Filter Chips -------------------- */
  function getHistoryFilters() {
    return {
      search: document.getElementById("filter-search").value.trim(),
      type: document.getElementById("filter-type").value,
      severity: document.getElementById("filter-severity").value,
      source: document.getElementById("filter-source").value,
      since: document.getElementById("filter-since").value,
      until: document.getElementById("filter-until").value,
    };
  }

  function renderActiveChips() {
    const container = document.getElementById("history-active-chips");
    clearEl(container);
    const filters = getHistoryFilters();
    const fieldMap = {
      search: ["Search", "filter-search"],
      type: ["Type", "filter-type"],
      severity: ["Severity", "filter-severity"],
      source: ["Source", "filter-source"],
      since: ["From", "filter-since"],
      until: ["To", "filter-until"],
    };

    let count = 0;
    Object.entries(filters).forEach(([key, val]) => {
      if (!val) return;
      count += 1;
      const [label, inputId] = fieldMap[key];
      const chip = el("span", "filter-chip");
      const text = el("span", null, `${label}: ${val}`);
      const rm = el("button", null, "×");
      rm.type = "button";
      rm.setAttribute("aria-label", `Remove ${label} filter`);
      rm.addEventListener("click", () => {
        document.getElementById(inputId).value = "";
        state.historyPage = 1;
        loadHistory();
      });
      chip.append(text, rm);
      container.appendChild(chip);
    });

    container.classList.toggle("hidden", count === 0);
  }

  function buildHistoryQuery(includePaging = true) {
    const params = new URLSearchParams();
    if (includePaging) {
      params.set("page", String(state.historyPage));
      params.set("per_page", String(state.historyPerPage));
    }
    const f = getHistoryFilters();
    Object.entries(f).forEach(([k, v]) => {
      if (v) params.set(k, v);
    });
    return params.toString();
  }

  async function loadHistory() {
    const tbody = document.getElementById("history-tbody");
    renderActiveChips();
    renderTableSkeleton(tbody, 7, 6);

    try {
      const data = await apiFetch(`/api/events?${buildHistoryQuery(true)}`);
      const items = data.items || [];
      if (!items.length) {
        renderEmptyRow(tbody, 7, "No matching events found. Try clearing filters.");
      } else {
        clearEl(tbody);
        items.forEach((ev) => {
          const normType = String(ev.event_type || "").toLowerCase();
          const tr = el("tr", `ev-row-${normType}`);
          const idTd = el("td", "mono nowrap", ev.id);
          const srcTd = el("td");
          srcTd.appendChild(makeSourceBadge(ev.event_source));
          const typeTd = el("td");
          typeTd.appendChild(makeTypeBadge(ev.event_type));
          tr.append(idTd, makeTimeCell(ev.timestamp), srcTd, typeTd, makeSeverityCell(ev.severity), makePathCell(ev.src_path), makePathCell(ev.dest_path));
          tbody.appendChild(tr);
        });
      }
      document.getElementById("history-page-info").textContent =
        `Page ${data.page} of ${data.pages} (${data.total} events)`;
      document.getElementById("history-prev-btn").disabled = data.page <= 1;
      document.getElementById("history-next-btn").disabled = data.page >= data.pages;
    } catch (err) {
      renderErrorRow(tbody, 7, err.message, loadHistory);
    }
  }

  /* -------------------- Alerts (Grouped by Severity) -------------------- */
  async function loadAlerts() {
    const container = document.getElementById("alerts-groups");
    clearEl(container);
    container.appendChild(el("div", "skeleton-line"));

    const ackFilter = document.getElementById("alerts-ack-filter").value;
    try {
      const data = await apiFetch(
        `/api/alerts?acknowledged=${encodeURIComponent(ackFilter)}&page=${state.alertsPage}&per_page=25`
      );
      const items = data.items || [];
      clearEl(container);

      if (!items.length) {
        container.appendChild(el("div", "empty-cell", "No alerts match the current filter."));
      } else {
        const order = ["critical", "high", "medium", "low", "info"];
        const grouped = new Map();
        order.forEach((s) => grouped.set(s, []));
        items.forEach((al) => {
          const s = grouped.has(al.severity) ? al.severity : "info";
          grouped.get(s).push(al);
        });

        const tz = getUtcOffsetLabel();
        order.forEach((sev) => {
          const list = grouped.get(sev);
          if (!list.length) return;

          const groupBox = el("div", "alert-group");
          const hdr = el("div", "alert-group-header");
          hdr.appendChild(makeSeverityBadge(sev));
          hdr.appendChild(el("span", "muted small", `${list.length} alert(s)`));
          groupBox.appendChild(hdr);

          const wrap = el("div", "table-wrap");
          const table = el("table", "data-table");
          const thead = el("thead");
          const headRow = el("tr");
          [`Time (${tz})`, "Rule", "Details", "Status", "Action"].forEach((col) => {
            const th = el("th", null, col);
            th.scope = "col";
            headRow.appendChild(th);
          });
          thead.appendChild(headRow);
          table.appendChild(thead);

          const tbody = el("tbody");
          list.forEach((al) => {
            const tr = el("tr");
            const ruleTd = el("td", "nowrap");
            ruleTd.appendChild(el("code", "mono", al.rule_name));
            if (al.threshold) {
              ruleTd.appendChild(el("div", "muted small", `Threshold: ${al.threshold}`));
            }
            const msgTd = el("td");
            msgTd.appendChild(el("div", null, al.message));
            if (al.supporting_events) {
              msgTd.appendChild(el("div", "muted small", `Supporting events: ${al.supporting_events}`));
            }

            const statusTd = el("td", "nowrap");
            const statusBadge = al.acknowledged
              ? el("span", "badge badge-low", "Acknowledged")
              : el("span", "badge badge-medium", "Open");
            statusTd.appendChild(statusBadge);

            const actTd = el("td", "nowrap");
            if (al.acknowledged) {
              actTd.appendChild(el("span", "muted small", "Done"));
            } else {
              const ackBtn = el("button", "btn btn-secondary btn-sm", "Acknowledge");
              ackBtn.type = "button";
              ackBtn.addEventListener("click", async () => {
                ackBtn.disabled = true;
                ackBtn.textContent = "Saving...";
                try {
                  await apiFetch(`/api/alerts/${encodeURIComponent(al.id)}/ack`, { method: "POST" });
                  await loadAlerts();
                  await loadStats();
                } catch (err) {
                  ackBtn.disabled = false;
                  ackBtn.textContent = "Acknowledge";
                  showError(err.message);
                }
              });
              actTd.appendChild(ackBtn);
            }
            tr.append(makeTimeCell(al.timestamp), ruleTd, msgTd, statusTd, actTd);
            tbody.appendChild(tr);
          });
          table.appendChild(tbody);
          wrap.appendChild(table);
          groupBox.appendChild(wrap);
          container.appendChild(groupBox);
        });
      }

      document.getElementById("alerts-page-info").textContent =
        `Page ${data.page} of ${data.pages} (${data.total} alerts)`;
      document.getElementById("alerts-prev-btn").disabled = data.page <= 1;
      document.getElementById("alerts-next-btn").disabled = data.page >= data.pages;
    } catch (err) {
      clearEl(container);
      const errBox = el("div", "empty-cell", `${err.message} `);
      const retry = el("button", "btn btn-secondary btn-sm", "Retry");
      retry.type = "button";
      retry.addEventListener("click", loadAlerts);
      errBox.appendChild(retry);
      container.appendChild(errBox);
    }
  }

  /* -------------------- Tag/Chip Inputs & Settings -------------------- */
  function createTagInput(wrapId, inputId, normalizeFn = (v) => v) {
    const wrap = document.getElementById(wrapId);
    const input = document.getElementById(inputId);
    let tags = [];

    function render() {
      wrap.querySelectorAll(".tag-chip").forEach((n) => n.remove());
      tags.forEach((tag, idx) => {
        const chip = el("span", "tag-chip");
        chip.appendChild(el("span", null, tag));
        const rm = el("button", null, "×");
        rm.type = "button";
        rm.setAttribute("aria-label", `Remove ${tag}`);
        rm.addEventListener("click", () => {
          tags.splice(idx, 1);
          render();
        });
        chip.appendChild(rm);
        wrap.insertBefore(chip, input);
      });
    }

    function addFromText(raw) {
      raw.split(/[\n,]/).map((s) => normalizeFn(s.trim())).filter(Boolean).forEach((val) => {
        if (!tags.includes(val)) tags.push(val);
      });
      input.value = "";
      render();
    }

    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === ",") {
        e.preventDefault();
        if (input.value.trim()) addFromText(input.value);
      } else if (e.key === "Backspace" && !input.value && tags.length) {
        tags.pop();
        render();
      }
    });
    input.addEventListener("blur", () => {
      if (input.value.trim()) addFromText(input.value);
    });

    return {
      setTags(list) {
        tags = Array.isArray(list) ? list.map((s) => normalizeFn(String(s).trim())).filter(Boolean) : [];
        render();
      },
      getTags() {
        if (input.value.trim()) addFromText(input.value);
        return [...tags];
      },
    };
  }

  function populateSettingsForm(cfg) {
    document.getElementById("cfg-watch-path").value = cfg.watch_path || "";
    document.getElementById("cfg-recursive").checked = Boolean(cfg.recursive);
    document.getElementById("cfg-debounce").value = cfg.debounce_seconds ?? 1.0;
    document.getElementById("hood-debounce").textContent = `${cfg.debounce_seconds ?? 1.0}s`;

    state.tagInputs.ignore.setTags(cfg.ignore_patterns || []);

    const al = cfg.alerts || {};
    document.getElementById("cfg-mass-del-count").value = al.mass_delete_count ?? 5;
    document.getElementById("cfg-mass-del-win").value = al.mass_delete_window_seconds ?? 10;
    document.getElementById("cfg-burst-mod-count").value = al.burst_modify_count ?? 10;
    document.getElementById("cfg-burst-mod-win").value = al.burst_modify_window_seconds ?? 10;
    state.tagInputs.suspicious.setTags(al.suspicious_extensions || []);
    state.tagInputs.ransom.setTags(al.ransomware_extensions || []);
    document.getElementById("cfg-work-hours-enabled").checked = Boolean(al.working_hours_enabled);
    document.getElementById("cfg-work-start").value = al.working_hours_start || "08:00";
    document.getElementById("cfg-work-end").value = al.working_hours_end || "20:00";

    const oa = cfg.os_audit || {};
    document.getElementById("cfg-audit-enabled").checked = Boolean(oa.enabled);
    document.getElementById("cfg-audit-actor").checked = Boolean(oa.collect_actor_info);

    const watchPath = cfg.watch_path || "";
    const sensList = oa.sensitive_folders || [];
    document.getElementById("cfg-folder-sensitive").checked = sensList.includes(watchPath);
    const allowedMap = oa.folder_allowed_accounts || {};
    document.getElementById("cfg-allowed-accounts").value = (allowedMap[watchPath] || []).join(", ");

    const aa = cfg.access_alerts || {};
    document.getElementById("cfg-acc-many-files").value = aa.many_files_count ?? 50;
    document.getElementById("cfg-acc-burst").value = aa.burst_access_count ?? 100;
    document.getElementById("cfg-acc-sens-count").value = aa.sensitive_folder_count ?? 10;
    document.getElementById("cfg-acc-denied").value = aa.denied_count ?? 5;
  }

  async function loadConfig() {
    try {
      const cfg = await apiFetch("/api/config");
      state.loadedConfig = cfg;
      populateSettingsForm(cfg);
      await loadStatus();
    } catch (err) {
      if (err.message !== "Backend unreachable") showError(err.message);
    }
  }

  function validateSettingsInline() {
    let valid = true;
    const pathVal = document.getElementById("cfg-watch-path").value.trim();
    const errPath = document.getElementById("err-watch-path");
    if (!pathVal) {
      errPath.textContent = "Monitored directory path is required.";
      valid = false;
    } else {
      errPath.textContent = "";
    }

    const debounceVal = Number(document.getElementById("cfg-debounce").value);
    const errDeb = document.getElementById("err-debounce");
    if (Number.isNaN(debounceVal) || debounceVal < 0 || debounceVal > 60) {
      errDeb.textContent = "Debounce must be between 0 and 60 seconds.";
      valid = false;
    } else {
      errDeb.textContent = "";
    }
    return valid;
  }

  async function saveConfig(evt) {
    evt.preventDefault();
    const feedback = document.getElementById("settings-feedback");
    if (!validateSettingsInline()) {
      feedback.textContent = "Please fix highlighted validation errors.";
      return;
    }
    feedback.textContent = "Saving...";

    const payload = {
      watch_path: document.getElementById("cfg-watch-path").value.trim(),
      recursive: document.getElementById("cfg-recursive").checked,
      debounce_seconds: Number(document.getElementById("cfg-debounce").value),
      ignore_patterns: state.tagInputs.ignore.getTags(),
      os_audit: {
        enabled: document.getElementById("cfg-audit-enabled").checked,
        collect_actor_info: document.getElementById("cfg-audit-actor").checked,
      },
      access_alerts: {
        many_files_count: Number(document.getElementById("cfg-acc-many-files").value || 50),
        burst_access_count: Number(document.getElementById("cfg-acc-burst").value || 100),
        sensitive_folder_count: Number(document.getElementById("cfg-acc-sens-count").value || 10),
        denied_count: Number(document.getElementById("cfg-acc-denied").value || 5),
      },
      alerts: {
        mass_delete_count: Number(document.getElementById("cfg-mass-del-count").value),
        mass_delete_window_seconds: Number(document.getElementById("cfg-mass-del-win").value),
        burst_modify_count: Number(document.getElementById("cfg-burst-mod-count").value),
        burst_modify_window_seconds: Number(document.getElementById("cfg-burst-mod-win").value),
        suspicious_extensions: state.tagInputs.suspicious.getTags(),
        ransomware_extensions: state.tagInputs.ransom.getTags(),
        working_hours_enabled: document.getElementById("cfg-work-hours-enabled").checked,
        working_hours_start: document.getElementById("cfg-work-start").value,
        working_hours_end: document.getElementById("cfg-work-end").value,
      },
    };

    try {
      const res = await apiFetch("/api/config", { method: "PUT", body: JSON.stringify(payload) });
      const allowedText = document.getElementById("cfg-allowed-accounts").value;
      const allowedArr = allowedText.split(",").map((s) => s.trim()).filter(Boolean);
      await apiFetch("/api/windows-audit/folder-policy", {
        method: "POST",
        body: JSON.stringify({
          folder_path: payload.watch_path,
          is_sensitive: document.getElementById("cfg-folder-sensitive").checked,
          allowed_accounts: allowedArr,
        }),
      });
      state.loadedConfig = res.config || payload;
      document.getElementById("hood-debounce").textContent = `${state.loadedConfig.debounce_seconds}s`;
      feedback.textContent = "Configuration saved and applied.";
      await loadStatus();
    } catch (err) {
      feedback.textContent = `Error: ${err.message}`;
    }
  }

  /* -------------------- SSE Real-Time Stream -------------------- */
  function connectStream() {
    if (typeof EventSource === "undefined") {
      state.sseConnected = false;
      syncStreamBadge();
      return;
    }
    if (state.eventSource) state.eventSource.close();

    const es = new EventSource("/api/stream");
    state.eventSource = es;

    es.addEventListener("connected", () => {
      state.sseConnected = true;
      syncStreamBadge();
    });

    es.addEventListener("event", (msg) => {
      if (state.livePaused) return;
      try {
        const ev = JSON.parse(msg.data);
        ev._justArrived = true;
        state.liveEvents.unshift(ev);
        if (state.liveEvents.length > 100) state.liveEvents.pop();

        if (state.currentView === "dashboard") {
          const tbody = document.getElementById("recent-events-tbody");
          if (tbody.querySelector(".empty-cell")) clearEl(tbody);
          tbody.prepend(buildRecentRow(ev, true));
          while (tbody.children.length > 12) tbody.lastChild.remove();
          loadStats();
        } else if (state.currentView === "live") {
          renderLiveTable();
        }
      } catch (_) {}
    });

    es.addEventListener("alert", (msg) => {
      try {
        const al = JSON.parse(msg.data);
        if (al.id && al.id > state.lastAlertId) {
          state.lastAlertId = al.id;
          showToast(al);
        }
        loadStats();
        loadAccessStats();
        if (state.currentView === "alerts") loadAlerts();
      } catch (_) {}
    });

    es.addEventListener("access", () => {
      if (state.currentView === "dashboard") {
        loadAccessStats();
      } else if (state.currentView === "access-logs") {
        loadAccessLogs();
      }
    });

    es.onerror = () => {
      state.sseConnected = false;
      syncStreamBadge();
    };
  }

  /* -------------------- Event Bindings -------------------- */
  function bindEvents() {
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });

    document.getElementById("toggle-monitor-btn").addEventListener("click", toggleMonitor);
    document.getElementById("dismiss-error-btn").addEventListener("click", () => showError(""));
    document.getElementById("retry-backend-btn").addEventListener("click", () => {
      loadStatus();
      loadStats();
    });
    document.getElementById("refresh-btn").addEventListener("click", () => {
      loadStatus();
      loadStats();
      loadAccessStats();
      loadRecentEvents();
      if (state.currentView === "access-logs") loadAccessLogs();
      if (state.currentView === "history") loadHistory();
      if (state.currentView === "alerts") loadAlerts();
    });

    document.getElementById("access-filter-form").addEventListener("submit", (e) => {
      e.preventDefault();
      state.accessPage = 1;
      loadAccessLogs();
    });
    document.getElementById("acc-hide-bg").addEventListener("change", () => {
      state.accessPage = 1;
      loadAccessLogs();
    });
    document.getElementById("acc-per-page").addEventListener("change", (e) => {
      state.accessPerPage = Number(e.target.value) || 25;
      state.accessPage = 1;
      loadAccessLogs();
    });
    document.getElementById("acc-filter-reset-btn").addEventListener("click", () => {
      document.getElementById("access-filter-form").reset();
      state.accessPage = 1;
      loadAccessLogs();
    });
    document.getElementById("acc-prev-btn").addEventListener("click", () => {
      if (state.accessPage > 1) { state.accessPage -= 1; loadAccessLogs(); }
    });
    document.getElementById("acc-next-btn").addEventListener("click", () => {
      state.accessPage += 1;
      loadAccessLogs();
    });
    document.getElementById("acc-export-csv-btn").addEventListener("click", () => {
      window.location.href = `/api/access-logs/export?${buildAccessQuery(false)}`;
    });
    document.getElementById("acc-detail-close").addEventListener("click", () => {
      document.getElementById("access-detail-panel").classList.add("hidden");
    });

    document.getElementById("btn-sacl-add").addEventListener("click", async () => {
      const fb = document.getElementById("sacl-action-feedback");
      fb.textContent = "Adding SACL...";
      try {
        await apiFetch("/api/windows-audit/sacl/add", {
          method: "POST",
          body: JSON.stringify({ path: document.getElementById("cfg-watch-path").value.trim() }),
        });
        fb.textContent = "FileGuard SACL added (inheritable Success+Failure).";
        await loadStatus();
      } catch (err) {
        fb.textContent = `Error: ${err.message}`;
      }
    });

    document.getElementById("btn-sacl-remove").addEventListener("click", async () => {
      const fb = document.getElementById("sacl-action-feedback");
      fb.textContent = "Removing FileGuard SACL...";
      try {
        await apiFetch("/api/windows-audit/sacl/remove", {
          method: "POST",
          body: JSON.stringify({ path: document.getElementById("cfg-watch-path").value.trim() }),
        });
        fb.textContent = "FileGuard SACL removed.";
        await loadStatus();
      } catch (err) {
        fb.textContent = `Error: ${err.message}`;
      }
    });

    document.querySelectorAll("[data-bucket]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.bucket = btn.dataset.bucket;
        document.querySelectorAll("[data-bucket]").forEach((b) => b.classList.toggle("active", b === btn));
        loadStats();
      });
    });

    document.getElementById("live-pause-btn").addEventListener("click", (e) => {
      state.livePaused = !state.livePaused;
      e.currentTarget.textContent = state.livePaused ? "Resume Feed" : "Pause Feed";
    });
    document.getElementById("live-clear-btn").addEventListener("click", () => {
      state.liveEvents = [];
      renderLiveTable();
    });

    document.getElementById("history-filter-form").addEventListener("submit", (e) => {
      e.preventDefault();
      state.historyPage = 1;
      loadHistory();
    });
    document.getElementById("history-per-page").addEventListener("change", (e) => {
      state.historyPerPage = Number(e.target.value) || 20;
      state.historyPage = 1;
      loadHistory();
    });
    document.getElementById("filter-reset-btn").addEventListener("click", () => {
      document.getElementById("history-filter-form").reset();
      state.historyPage = 1;
      loadHistory();
    });
    document.getElementById("history-prev-btn").addEventListener("click", () => {
      if (state.historyPage > 1) { state.historyPage -= 1; loadHistory(); }
    });
    document.getElementById("history-next-btn").addEventListener("click", () => {
      state.historyPage += 1;
      loadHistory();
    });
    document.getElementById("export-csv-btn").addEventListener("click", () => {
      window.location.href = `/api/events/export?${buildHistoryQuery(false)}`;
    });

    document.getElementById("alerts-ack-filter").addEventListener("change", () => {
      state.alertsPage = 1;
      loadAlerts();
    });
    document.getElementById("alerts-prev-btn").addEventListener("click", () => {
      if (state.alertsPage > 1) { state.alertsPage -= 1; loadAlerts(); }
    });
    document.getElementById("alerts-next-btn").addEventListener("click", () => {
      state.alertsPage += 1;
      loadAlerts();
    });
    document.getElementById("ack-all-btn").addEventListener("click", async () => {
      try {
        await apiFetch("/api/alerts/ack-all", { method: "POST" });
        await loadAlerts();
        await loadStats();
      } catch (err) {
        showError(err.message);
      }
    });

    const normExt = (v) => (v && !v.startsWith(".") ? `.${v.toLowerCase()}` : v.toLowerCase());
    state.tagInputs.ignore = createTagInput("tag-ignore", "cfg-ignore-entry");
    state.tagInputs.suspicious = createTagInput("tag-suspicious", "cfg-suspicious-entry", normExt);
    state.tagInputs.ransom = createTagInput("tag-ransom", "cfg-ransom-entry", normExt);

    document.getElementById("settings-form").addEventListener("submit", saveConfig);
    document.getElementById("settings-reset-btn").addEventListener("click", () => {
      if (state.loadedConfig) populateSettingsForm(state.loadedConfig);
      document.getElementById("err-watch-path").textContent = "";
      document.getElementById("err-debounce").textContent = "";
      document.getElementById("settings-feedback").textContent = "Reverted unsaved edits.";
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    initTheme();
    initSidebar();
    initTimeHeaders();
    syncAuditBannerVisibility();
    syncStreamBadge();
    bindEvents();
    loadStatus();
    loadConfig();
    loadStats();
    loadAccessStats();
    loadRecentEvents();
    connectStream();

    state.pollTimer = setInterval(() => {
      loadStatus();
      if (state.currentView === "dashboard") {
        loadStats();
        loadAccessStats();
        loadRecentEvents();
      }
    }, 5000);
  });
})();
