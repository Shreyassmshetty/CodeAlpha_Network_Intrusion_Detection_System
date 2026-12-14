/* NetShield NIDS - Standalone Flask Dashboard Client */

const charts = {};

function escapeText(value) {
  const span = document.createElement("span");
  span.textContent = value == null ? "" : String(value);
  return span.innerHTML;
}

async function fetchJson(url, options) {
  const res = await fetch(url, options);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

function renderChart(id, type, labels, values, color) {
  const ctx = document.getElementById(id);
  if (!ctx || typeof Chart === "undefined") return;
  if (charts[id]) charts[id].destroy();
  charts[id] = new Chart(ctx, {
    type,
    data: {
      labels,
      datasets: [{ data: values, backgroundColor: color, borderColor: color, borderWidth: 1 }],
    },
    options: {
      responsive: true,
      plugins: { legend: { display: false } },
      scales: {
        x: { ticks: { color: "#94a3b8" }, grid: { color: "#1e293b" } },
        y: { ticks: { color: "#94a3b8" }, grid: { color: "#1e293b" }, beginAtZero: true },
      },
    },
  });
}

async function refreshAll() {
  const [status, stats, alertsRes, eventsRes, rulesRes] = await Promise.all([
    fetchJson("/api/status"),
    fetchJson("/api/stats"),
    fetchJson(
      `/api/alerts?severity=${encodeURIComponent(document.getElementById("filter-severity").value)}&ip=${encodeURIComponent(document.getElementById("filter-ip").value)}`
    ),
    fetchJson("/api/events"),
    fetchJson("/api/rules"),
  ]);

  document.getElementById("suricata-status-text").textContent = status.status_message;
  const modeLabel = status.active_mode === "test" ? "TEST LAB DATASET (Labeled Test Data)" : "LIVE SURICATA EVE JSON";
  document.getElementById("source-banner").textContent = `${modeLabel} · Interface: ${status.interface}`;

  const s = stats.summary;
  document.getElementById("kpi-total").textContent = s.total_alerts;
  document.getElementById("kpi-critical").textContent = s.critical_alerts;
  document.getElementById("kpi-high").textContent = s.high_alerts;
  document.getElementById("kpi-medium").textContent = s.medium_alerts;
  document.getElementById("kpi-low").textContent = s.low_alerts;
  document.getElementById("kpi-events").textContent = s.total_monitored_events;

  renderChart("chart-timeline", "line", stats.alerts_over_time.map((d) => d.time), stats.alerts_over_time.map((d) => d.total), "#0ea5e9");
  renderChart("chart-severity", "bar", stats.severity_distribution.map((d) => d.name), stats.severity_distribution.map((d) => d.count), ["#ef4444", "#f97316", "#eab308", "#38bdf8"]);
  renderChart("chart-protocol", "bar", stats.protocol_distribution.map((d) => d.protocol), stats.protocol_distribution.map((d) => d.count), "#38bdf8");
  renderChart("chart-src-ip", "bar", stats.top_source_ips.map((d) => d.ip), stats.top_source_ips.map((d) => d.count), "#f97316");

  const tbody = document.getElementById("alerts-tbody");
  tbody.innerHTML = "";
  for (const a of alertsRes.alerts) {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td class="mono">${escapeText(a.alert_id)}</td>
      <td class="mono">${escapeText(a.timestamp.slice(0, 19).replace("T", " "))}</td>
      <td class="mono">${escapeText(a.src_ip)}</td>
      <td class="mono">${escapeText(a.dest_ip)}</td>
      <td class="mono">${escapeText(a.protocol)}</td>
      <td class="sev-${escapeText(a.severity.toLowerCase())}">${escapeText(a.severity)}</td>
      <td>${escapeText(a.message)}</td>
      <td class="mono">${escapeText(a.data_source)}</td>
      <td>${a.reviewed ? "Reviewed" : "Open"}</td>
    `;
    tr.addEventListener("click", () => showAlertDetail(a));
    tbody.appendChild(tr);
  }

  const eventsBody = document.getElementById("events-tbody");
  eventsBody.innerHTML = "";
  for (const e of eventsRes.events.slice(0, 50)) {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td class="mono">${escapeText(e.timestamp.slice(0, 19).replace("T", " "))}</td>
      <td class="mono">${escapeText(e.event_type)}</td>
      <td class="mono">${escapeText(e.src_ip)}</td>
      <td class="mono">${escapeText(e.dest_ip)}</td>
      <td class="mono">${escapeText(e.protocol)}</td>
      <td>${escapeText(e.summary)}</td>
    `;
    eventsBody.appendChild(tr);
  }

  const rulesBody = document.getElementById("rules-tbody");
  rulesBody.innerHTML = "";
  for (const r of rulesRes.rules) {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td class="mono">${escapeText(r.sid)}</td>
      <td class="mono">${escapeText(r.protocol)}</td>
      <td class="mono">${escapeText(r.priority)}</td>
      <td>${escapeText(r.classtype)}</td>
      <td>${escapeText(r.message)}</td>
    `;
    rulesBody.appendChild(tr);
  }
}

function showAlertDetail(alert) {
  const box = document.getElementById("alert-detail");
  box.classList.remove("hidden");
  box.innerHTML = `
    <h2>Alert ${escapeText(alert.alert_id)} · ${escapeText(alert.severity)} (${escapeText(alert.data_source)})</h2>
    <p>${escapeText(alert.message)}</p>
    <p class="subtitle">${escapeText(alert.response_guidance.policy_notice)}</p>
    <h3>Investigation Steps</h3>
    <ul>${alert.response_guidance.investigation_steps.map((s) => `<li>${escapeText(s)}</li>`).join("")}</ul>
    <button id="btn-mark-reviewed" class="btn btn-primary">${alert.reviewed ? "Mark Unreviewed" : "Mark as Reviewed"}</button>
    <button id="btn-notify-admin" class="btn">Notify Administrator</button>
  `;
  document.getElementById("btn-mark-reviewed").addEventListener("click", async () => {
    await fetchJson(`/api/alerts/${encodeURIComponent(alert.alert_id)}/review`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ reviewed: !alert.reviewed }),
    });
    refreshAll();
  });
  document.getElementById("btn-notify-admin").addEventListener("click", async () => {
    await fetchJson(`/api/alerts/${encodeURIComponent(alert.alert_id)}/notify`, { method: "POST" });
    refreshAll();
  });
}

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".view").forEach((v) => v.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById(`view-${btn.dataset.view}`).classList.add("active");
    });
  });

  document.getElementById("btn-mode-real").addEventListener("click", async () => {
    await fetchJson("/api/mode", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ mode: "real" }) });
    refreshAll();
  });

  document.getElementById("btn-mode-test").addEventListener("click", async () => {
    await fetchJson("/api/mode", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ mode: "test" }) });
    refreshAll();
  });

  document.getElementById("filter-ip").addEventListener("input", refreshAll);
  document.getElementById("filter-severity").addEventListener("change", refreshAll);

  refreshAll();
  setInterval(refreshAll, 5000);
});
