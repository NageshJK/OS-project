(() => {
  "use strict";

  const state = {
    currentView: "dashboard",
    bucket: "hour",
    historyPage: 1,
    alertsPage: 1,
    livePaused: false,
    liveEvents: [],
    lastAlertId: 0,
    timelineChart: null,
    typeChart: null,
    eventSource: null,
    pollTimer: null,
    monitorRunning: false,
  };

  function escapeHtml(value) {
    if (value === null || value === undefined) return "";
    return String(value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function fmtTime(isoStr) {
    if (!isoStr) return "-";
    return isoStr.replace("T", " ").replace("Z", "");
  }

  function showError(msg) {
    const el = document.getElementById("global-error-banner");
    if (!msg) {
      el.classList.add("hidden");
      el.textContent = "";
      return;
    }
    el.textContent = msg;
    el.classList.remove("hidden");
  }

  async function apiFetch(url, options = {}) {
    const res = await fetch(url, {
      headers: { "Content-Type": "application/json" },
      ...options,
    });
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

  /* Theme Handling */
  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("fileguard-theme", theme);
    const label = document.getElementById("theme-label");
    const icon = document.getElementById("theme-icon");
    if (theme === "light") {
      label.textContent = "Dark Mode";
      icon.innerHTML = "&#9728;";
    } else {
      label.textContent = "Light Mode";
      icon.innerHTML = "&#9790;";
    }
    if (state.timelineChart || state.typeChart) {
      loadStats();
    }
  }

  function initTheme() {
    const saved = localStorage.getItem("fileguard-theme") || "dark";
    applyTheme(saved === "light" ? "light" : "dark");
    document.getElementById("theme-toggle-btn").addEventListener("click", () => {
      const current = document.documentElement.getAttribute("data-theme");
      applyTheme(current === "dark" ? "light" : "dark");
    });
  }

  /* Navigation & Responsive Sidebar */
  const VIEW_TITLES = {
    dashboard: "Security Overview",
    live: "Live Event Stream",
    history: "Event History",
    alerts: "Security Alerts",
    settings: "Settings & Rules",
  };

  function setSidebarOpen(open) {
    const sidebar = document.getElementById("sidebar");
    const backdrop = document.getElementById("sidebar-backdrop");
    const menuBtn = document.getElementById("mobile-menu-btn");
    sidebar.classList.toggle("open", open);
    backdrop.classList.toggle("hidden", !open);
    menuBtn.setAttribute("aria-expanded", String(open));
  }

  function switchView(view) {
    state.currentView = view;
    document.getElementById("page-title").textContent = VIEW_TITLES[view] || "Dashboard";

    document.querySelectorAll(".nav-item").forEach((btn) => {
      const isActive = btn.dataset.view === view;
      btn.classList.toggle("active", isActive);
      if (isActive) btn.setAttribute("aria-current", "page");
      else btn.removeAttribute("aria-current");
    });

    document.querySelectorAll(".view-section").forEach((sec) => {
      sec.classList.toggle("hidden", sec.id !== `view-${view}`);
      sec.classList.toggle("active", sec.id === `view-${view}`);
    });

    setSidebarOpen(false);

    if (view === "dashboard") {
      loadStats();
      loadRecentEvents();
    } else if (view === "live") {
      renderLiveTable();
    } else if (view === "history") {
      loadHistory();
    } else if (view === "alerts") {
      loadAlerts();
    } else if (view === "settings") {
      loadConfig();
    }
  }

  /* Badges */
  function sourceBadge(src) {
    const label = src === "os_audit" ? "OS AUDIT" : "FS CHANGE";
    const cls = src === "os_audit" ? "badge-os_audit" : "badge-fs_change";
    return `<span class="badge ${cls}">${label}</span>`;
  }

  function severityBadge(sev) {
    const norm = ["info", "low", "medium", "high", "critical"].includes(sev) ? sev : "info";
    return `<span class="badge badge-${norm}">${escapeHtml(norm)}</span>`;
  }

  /* Toasts */
  function showToast(alertItem) {
    const container = document.getElementById("toast-container");
    const toast = document.createElement("div");
    const sev = alertItem.severity || "medium";
    toast.className = `toast toast-${escapeHtml(sev)}`;
    toast.innerHTML = `
      <div class="toast-title">[${escapeHtml(sev.toUpperCase())}] ${escapeHtml(alertItem.rule_name)}</div>
      <div>${escapeHtml(alertItem.message)}</div>
    `;
    container.prepend(toast);
    while (container.children.length > 4) {
      container.lastChild.remove();
    }
    setTimeout(() => {
      toast.remove();
    }, 6500);
  }

  /* Status */
  async function loadStatus() {
    try {
      const data = await apiFetch("/api/status");
      showError(data.last_error || "");

      document.getElementById("topbar-watch-path").textContent = data.watch_path || "-";
      const pill = document.getElementById("monitor-status-pill");
      const statusText = document.getElementById("monitor-status-text");
      const btn = document.getElementById("toggle-monitor-btn");

      state.monitorRunning = Boolean(data.running);
      pill.classList.remove("status-running", "status-stopped", "status-external");

      if (data.running) {
        pill.classList.add("status-running");
        statusText.textContent = "Monitoring Active";
        btn.textContent = "Stop Monitor";
        btn.className = "btn btn-danger";
        btn.disabled = false;
      } else if (data.external_monitor) {
        pill.classList.add("status-external");
        statusText.textContent = `CLI Running (PID ${data.external_monitor.pid})`;
        btn.textContent = "External CLI Active";
        btn.className = "btn btn-secondary";
        btn.disabled = true;
      } else {
        pill.classList.add("status-stopped");
        statusText.textContent = "Stopped";
        btn.textContent = "Start Monitor";
        btn.className = "btn btn-primary";
        btn.disabled = false;
      }

      const auditBanner = document.getElementById("os-audit-banner");
      const auditText = document.getElementById("os-audit-text");
      const auditSub = document.getElementById("kpi-audit-state");
      const audit = data.os_audit || {};
      if (audit.available) {
        auditBanner.className = "audit-banner audit-available";
        auditText.textContent = `OS-level read auditing: active (${audit.backend})`;
        auditSub.textContent = `Backend: ${audit.backend}`;
      } else {
        auditBanner.className = "audit-banner audit-unavailable";
        auditText.textContent = `OS-level read auditing: unavailable (${audit.reason || "insufficient privileges"})`;
        auditSub.textContent = audit.reason || "Unavailable";
      }
    } catch (err) {
      showError(err.message);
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

  /* Stats & Charts */
  function chartPalette() {
    const isLight = document.documentElement.getAttribute("data-theme") === "light";
    return {
      text: isLight ? "#334155" : "#cbd5e1",
      grid: isLight ? "rgba(15,23,42,0.08)" : "rgba(148,163,184,0.14)",
      bar: isLight ? "#0284c7" : "#38bdf8",
    };
  }

  function renderCharts(stats) {
    if (typeof Chart === "undefined") return;
    const pal = chartPalette();

    const tlLabels = (stats.timeline || []).map((t) => t.bucket);
    const tlCounts = (stats.timeline || []).map((t) => t.count);
    const tlCtx = document.getElementById("timeline-chart").getContext("2d");

    if (state.timelineChart) state.timelineChart.destroy();
    state.timelineChart = new Chart(tlCtx, {
      type: "bar",
      data: {
        labels: tlLabels.length ? tlLabels : ["No data"],
        datasets: [
          {
            label: "Events",
            data: tlCounts.length ? tlCounts : [0],
            backgroundColor: pal.bar,
            borderRadius: 4,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { ticks: { color: pal.text, maxRotation: 35 }, grid: { color: pal.grid } },
          y: { beginAtZero: true, ticks: { color: pal.text, precision: 0 }, grid: { color: pal.grid } },
        },
      },
    });

    const typeEntries = Object.entries(stats.counts_by_type || {});
    const typeLabels = typeEntries.length ? typeEntries.map(([k]) => k) : ["none"];
    const typeCounts = typeEntries.length ? typeEntries.map(([, v]) => v) : [1];
    const typeColors = typeEntries.length
      ? ["#22c55e", "#38bdf8", "#ef4444", "#f59e0b", "#a855f7", "#64748b"]
      : ["rgba(148,163,184,0.25)"];

    const typeCtx = document.getElementById("type-chart").getContext("2d");
    if (state.typeChart) state.typeChart.destroy();
    state.typeChart = new Chart(typeCtx, {
      type: "doughnut",
      data: {
        labels: typeLabels,
        datasets: [{ data: typeCounts, backgroundColor: typeColors, borderWidth: 0 }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { position: "bottom", labels: { color: pal.text } },
        },
      },
    });
  }

  async function loadStats() {
    try {
      const stats = await apiFetch(`/api/stats?bucket=${encodeURIComponent(state.bucket)}`);
      document.getElementById("kpi-total-events").textContent = stats.total_events ?? 0;
      const byType = stats.counts_by_type || {};
      document.getElementById("kpi-breakdown").textContent =
        `Created: ${byType.created || 0} | Modified: ${byType.modified || 0} | Deleted: ${byType.deleted || 0} | Moved: ${byType.moved || 0}`;

      const bySource = stats.counts_by_source || {};
      document.getElementById("kpi-fs-events").textContent = bySource.fs_change || 0;
      document.getElementById("kpi-audit-events").textContent = bySource.os_audit || 0;

      const openAlerts = stats.unacknowledged_alerts || 0;
      document.getElementById("kpi-open-alerts").textContent = openAlerts;
      document.getElementById("kpi-total-alerts").textContent = `${stats.total_alerts || 0} total alerts triggered`;

      const badge = document.getElementById("nav-alert-badge");
      badge.textContent = openAlerts;
      badge.classList.toggle("hidden", openAlerts <= 0);

      const topBody = document.getElementById("top-paths-tbody");
      const topPaths = stats.top_paths || [];
      if (!topPaths.length) {
        topBody.innerHTML = '<tr><td colspan="3" class="empty-cell">No activity recorded yet.</td></tr>';
      } else {
        topBody.innerHTML = topPaths
          .map(
            (item) => `
          <tr>
            <td class="mono">${escapeHtml(item.path)}</td>
            <td><strong>${escapeHtml(item.count)}</strong></td>
            <td class="mono">${escapeHtml(fmtTime(item.last_seen))}</td>
          </tr>`
          )
          .join("");
      }

      renderCharts(stats);
    } catch (err) {
      showError(err.message);
    }
  }

  /* Recent & Live Events */
  async function loadRecentEvents() {
    try {
      const data = await apiFetch("/api/events?page=1&per_page=12");
      const items = data.items || [];
      if (!state.liveEvents.length && items.length) {
        state.liveEvents = items.slice(0, 50);
      }
      renderRecentTable(items);
      if (state.currentView === "live") renderLiveTable();
    } catch (err) {
      showError(err.message);
    }
  }

  function renderRecentTable(items) {
    const tbody = document.getElementById("recent-events-tbody");
    if (!items.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-cell">Waiting for filesystem events...</td></tr>';
      return;
    }
    tbody.innerHTML = items
      .slice(0, 12)
      .map((ev) => {
        const pathDisplay = ev.dest_path ? `${ev.src_path} -> ${ev.dest_path}` : ev.src_path;
        return `
        <tr>
          <td class="mono">${escapeHtml(fmtTime(ev.timestamp))}</td>
          <td>${sourceBadge(ev.event_source)}</td>
          <td><strong>${escapeHtml(ev.event_type)}</strong></td>
          <td class="mono">${escapeHtml(pathDisplay)}</td>
          <td>${severityBadge(ev.severity)}</td>
        </tr>`;
      })
      .join("");
  }

  function renderLiveTable() {
    const tbody = document.getElementById("live-events-tbody");
    if (!state.liveEvents.length) {
      tbody.innerHTML =
        '<tr><td colspan="7" class="empty-cell">No live events yet. Create, edit, rename, or delete files in the watched folder.</td></tr>';
      return;
    }
    tbody.innerHTML = state.liveEvents
      .map((ev) => {
        const extra = [];
        if (ev.dest_path) extra.push(`-> ${ev.dest_path}`);
        if (ev.actor_process || ev.actor_user) {
          extra.push(`[${ev.actor_process || "?"} / ${ev.actor_user || "?"}]`);
        }
        return `
        <tr>
          <td class="mono">${escapeHtml(ev.id)}</td>
          <td class="mono">${escapeHtml(fmtTime(ev.timestamp))}</td>
          <td>${sourceBadge(ev.event_source)}</td>
          <td><strong>${escapeHtml(ev.event_type)}</strong></td>
          <td>${severityBadge(ev.severity)}</td>
          <td class="mono">${escapeHtml(ev.src_path)}</td>
          <td class="mono">${escapeHtml(extra.join(" ") || "-")}</td>
        </tr>`;
      })
      .join("");
  }

  /* History & CSV Export */
  function buildHistoryQuery(includePaging = true) {
    const params = new URLSearchParams();
    if (includePaging) {
      params.set("page", String(state.historyPage));
      params.set("per_page", "20");
    }
    const search = document.getElementById("filter-search").value.trim();
    const type = document.getElementById("filter-type").value;
    const severity = document.getElementById("filter-severity").value;
    const source = document.getElementById("filter-source").value;
    const since = document.getElementById("filter-since").value;
    const until = document.getElementById("filter-until").value;
    if (search) params.set("search", search);
    if (type) params.set("type", type);
    if (severity) params.set("severity", severity);
    if (source) params.set("source", source);
    if (since) params.set("since", since);
    if (until) params.set("until", until);
    return params.toString();
  }

  async function loadHistory() {
    const tbody = document.getElementById("history-tbody");
    try {
      const data = await apiFetch(`/api/events?${buildHistoryQuery(true)}`);
      const items = data.items || [];
      if (!items.length) {
        tbody.innerHTML = '<tr><td colspan="7" class="empty-cell">No matching events found.</td></tr>';
      } else {
        tbody.innerHTML = items
          .map(
            (ev) => `
          <tr>
            <td class="mono">${escapeHtml(ev.id)}</td>
            <td class="mono">${escapeHtml(fmtTime(ev.timestamp))}</td>
            <td>${sourceBadge(ev.event_source)}</td>
            <td><strong>${escapeHtml(ev.event_type)}</strong></td>
            <td>${severityBadge(ev.severity)}</td>
            <td class="mono">${escapeHtml(ev.src_path)}</td>
            <td class="mono">${escapeHtml(ev.dest_path || "-")}</td>
          </tr>`
          )
          .join("");
      }

      document.getElementById("history-page-info").textContent =
        `Page ${data.page} of ${data.pages} (${data.total} events)`;
      document.getElementById("history-prev-btn").disabled = data.page <= 1;
      document.getElementById("history-next-btn").disabled = data.page >= data.pages;
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">${escapeHtml(err.message)}</td></tr>`;
    }
  }

  /* Alerts */
  async function loadAlerts() {
    const tbody = document.getElementById("alerts-tbody");
    const ackFilter = document.getElementById("alerts-ack-filter").value;
    try {
      const data = await apiFetch(
        `/api/alerts?acknowledged=${encodeURIComponent(ackFilter)}&page=${state.alertsPage}&per_page=20`
      );
      const items = data.items || [];
      if (!items.length) {
        tbody.innerHTML = '<tr><td colspan="7" class="empty-cell">No alerts match the current filter.</td></tr>';
      } else {
        tbody.innerHTML = items
          .map((al) => {
            const ackBtn = al.acknowledged
              ? '<span class="muted">Done</span>'
              : `<button class="btn btn-secondary btn-sm ack-one-btn" type="button" data-id="${escapeHtml(al.id)}">Acknowledge</button>`;
            return `
            <tr>
              <td class="mono">${escapeHtml(al.id)}</td>
              <td class="mono">${escapeHtml(fmtTime(al.timestamp))}</td>
              <td><code>${escapeHtml(al.rule_name)}</code></td>
              <td>${severityBadge(al.severity)}</td>
              <td>${escapeHtml(al.message)}</td>
              <td>${al.acknowledged ? "Acknowledged" : "<strong>Open</strong>"}</td>
              <td>${ackBtn}</td>
            </tr>`;
          })
          .join("");
      }
      document.getElementById("alerts-page-info").textContent =
        `Page ${data.page} of ${data.pages} (${data.total} alerts)`;
      document.getElementById("alerts-prev-btn").disabled = data.page <= 1;
      document.getElementById("alerts-next-btn").disabled = data.page >= data.pages;
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">${escapeHtml(err.message)}</td></tr>`;
    }
  }

  /* Settings */
  async function loadConfig() {
    try {
      const cfg = await apiFetch("/api/config");
      document.getElementById("cfg-watch-path").value = cfg.watch_path || "";
      document.getElementById("cfg-recursive").checked = Boolean(cfg.recursive);
      document.getElementById("cfg-debounce").value = cfg.debounce_seconds ?? 1.0;
      document.getElementById("cfg-ignore").value = (cfg.ignore_patterns || []).join(", ");

      const al = cfg.alerts || {};
      document.getElementById("cfg-mass-del-count").value = al.mass_delete_count ?? 5;
      document.getElementById("cfg-mass-del-win").value = al.mass_delete_window_seconds ?? 10;
      document.getElementById("cfg-burst-mod-count").value = al.burst_modify_count ?? 10;
      document.getElementById("cfg-burst-mod-win").value = al.burst_modify_window_seconds ?? 10;
      document.getElementById("cfg-suspicious-ext").value = (al.suspicious_extensions || []).join(", ");
      document.getElementById("cfg-ransom-ext").value = (al.ransomware_extensions || []).join(", ");
      document.getElementById("cfg-work-hours-enabled").checked = Boolean(al.working_hours_enabled);
      document.getElementById("cfg-work-start").value = al.working_hours_start || "08:00";
      document.getElementById("cfg-work-end").value = al.working_hours_end || "20:00";

      const oa = cfg.os_audit || {};
      document.getElementById("cfg-audit-enabled").checked = Boolean(oa.enabled);
      document.getElementById("cfg-audit-actor").checked = Boolean(oa.collect_actor_info);
    } catch (err) {
      showError(err.message);
    }
  }

  async function saveConfig(evt) {
    evt.preventDefault();
    const feedback = document.getElementById("settings-feedback");
    feedback.textContent = "Saving...";
    const splitCsv = (val) =>
      val
        .split(/[\n,]/)
        .map((s) => s.trim())
        .filter(Boolean);

    const payload = {
      watch_path: document.getElementById("cfg-watch-path").value.trim(),
      recursive: document.getElementById("cfg-recursive").checked,
      debounce_seconds: Number(document.getElementById("cfg-debounce").value),
      ignore_patterns: splitCsv(document.getElementById("cfg-ignore").value),
      os_audit: {
        enabled: document.getElementById("cfg-audit-enabled").checked,
        collect_actor_info: document.getElementById("cfg-audit-actor").checked,
      },
      alerts: {
        mass_delete_count: Number(document.getElementById("cfg-mass-del-count").value),
        mass_delete_window_seconds: Number(document.getElementById("cfg-mass-del-win").value),
        burst_modify_count: Number(document.getElementById("cfg-burst-mod-count").value),
        burst_modify_window_seconds: Number(document.getElementById("cfg-burst-mod-win").value),
        suspicious_extensions: splitCsv(document.getElementById("cfg-suspicious-ext").value),
        ransomware_extensions: splitCsv(document.getElementById("cfg-ransom-ext").value),
        working_hours_enabled: document.getElementById("cfg-work-hours-enabled").checked,
        working_hours_start: document.getElementById("cfg-work-start").value,
        working_hours_end: document.getElementById("cfg-work-end").value,
      },
    };

    try {
      await apiFetch("/api/config", { method: "PUT", body: JSON.stringify(payload) });
      feedback.textContent = "Configuration saved and applied.";
      await loadStatus();
    } catch (err) {
      feedback.textContent = `Error: ${err.message}`;
    }
  }

  /* Real-time SSE Stream */
  function connectStream() {
    if (typeof EventSource === "undefined") return;
    if (state.eventSource) {
      state.eventSource.close();
    }
    const indicator = document.getElementById("stream-indicator");
    const es = new EventSource("/api/stream");
    state.eventSource = es;

    es.addEventListener("connected", () => {
      indicator.textContent = "Live SSE";
    });

    es.addEventListener("event", (msg) => {
      if (state.livePaused) return;
      try {
        const ev = JSON.parse(msg.data);
        state.liveEvents.unshift(ev);
        if (state.liveEvents.length > 100) state.liveEvents.pop();
        if (state.currentView === "dashboard") {
          renderRecentTable(state.liveEvents);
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
        if (state.currentView === "alerts") loadAlerts();
      } catch (_) {}
    });

    es.onerror = () => {
      indicator.textContent = "Polling Sync";
    };
  }

  /* Event Bindings */
  function bindEvents() {
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });

    document.getElementById("mobile-menu-btn").addEventListener("click", () => setSidebarOpen(true));
    document.getElementById("sidebar-close-btn").addEventListener("click", () => setSidebarOpen(false));
    document.getElementById("sidebar-backdrop").addEventListener("click", () => setSidebarOpen(false));
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") setSidebarOpen(false);
    });

    document.getElementById("toggle-monitor-btn").addEventListener("click", toggleMonitor);
    document.getElementById("refresh-btn").addEventListener("click", () => {
      loadStatus();
      loadStats();
      loadRecentEvents();
      if (state.currentView === "history") loadHistory();
      if (state.currentView === "alerts") loadAlerts();
    });

    document.querySelectorAll("[data-bucket]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.bucket = btn.dataset.bucket;
        document.querySelectorAll("[data-bucket]").forEach((b) =>
          b.classList.toggle("active", b === btn)
        );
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
    document.getElementById("filter-reset-btn").addEventListener("click", () => {
      document.getElementById("history-filter-form").reset();
      state.historyPage = 1;
      loadHistory();
    });
    document.getElementById("history-prev-btn").addEventListener("click", () => {
      if (state.historyPage > 1) {
        state.historyPage -= 1;
        loadHistory();
      }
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
      if (state.alertsPage > 1) {
        state.alertsPage -= 1;
        loadAlerts();
      }
    });
    document.getElementById("alerts-next-btn").addEventListener("click", () => {
      state.alertsPage += 1;
      loadAlerts();
    });
    document.getElementById("ack-all-btn").addEventListener("click", async () => {
      await apiFetch("/api/alerts/ack-all", { method: "POST" });
      loadAlerts();
      loadStats();
    });
    document.getElementById("alerts-tbody").addEventListener("click", async (e) => {
      const btn = e.target.closest(".ack-one-btn");
      if (!btn) return;
      const id = btn.dataset.id;
      await apiFetch(`/api/alerts/${encodeURIComponent(id)}/ack`, { method: "POST" });
      loadAlerts();
      loadStats();
    });

    document.getElementById("settings-form").addEventListener("submit", saveConfig);
  }

  document.addEventListener("DOMContentLoaded", () => {
    initTheme();
    bindEvents();
    loadStatus();
    loadStats();
    loadRecentEvents();
    connectStream();

    state.pollTimer = setInterval(() => {
      loadStatus();
      if (state.currentView === "dashboard") {
        loadStats();
        loadRecentEvents();
      }
    }, 5000);
  });
})();
