const state = {
  activeView: "overview",
  breakdownTab: "by_severity",
  findingTab: "ALL",
  dashboard: null,
  scans: [],
  assets: [],
  findings: [],
  pollTimer: null,
  hadActiveScans: false,
};

function showToast(msg, isError = false) {
  const el = document.getElementById("global-toast");
  el.textContent = msg;
  el.className = isError ? "toast error" : "toast";
  el.style.display = "block";
  setTimeout(() => {
    el.style.display = "none";
  }, 5500);
}

function escapeHtml(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function formatDateTime(isoStr) {
  if (!isoStr) return "-";
  const d = new Date(isoStr);
  if (Number.isNaN(d.getTime())) return String(isoStr);
  return d.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function renderReportsTable() {
  const repEl = document.getElementById("reports-table-body");
  if (!repEl) return;
  const includeHist = document.getElementById("report-include-history")?.checked ? "true" : "false";
  const done = state.scans.filter((s) => s.status === "completed");
  repEl.innerHTML = done.length
    ? done
        .map(
          (s) => `<tr>
            <td class="mono">#${s.id}</td>
            <td>${escapeHtml(s.name)}</td>
            <td class="tabular">${escapeHtml(formatDateTime(s.started_at))}</td>
            <td class="mono">${escapeHtml(s.target_spec)}</td>
            <td>
              <a class="btn btn-sm" href="/api/v1/reports/${s.id}?format=html&include_history=${includeHist}" target="_blank">Preview HTML</a>
              <a class="btn btn-sm btn-primary" href="/api/v1/reports/${s.id}?format=pdf&include_history=${includeHist}" target="_blank">Download PDF</a>
              <a class="btn btn-sm" href="/api/v1/reports/${s.id}?format=json&include_history=${includeHist}" target="_blank">JSON</a>
              <button class="btn btn-sm btn-danger" onclick="deleteScan(${s.id}, '${escapeHtml(s.name)}')">Delete</button>
            </td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="5" class="kpi-sub">Complete a scan first to export reports.</td></tr>`;
}

async function apiJson(url, options = {}) {
  const res = await fetch(url, options);
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const err = await res.json();
      if (err.detail) detail = err.detail;
    } catch (_) {}
    throw new Error(detail);
  }
  if (res.status === 204) return null;
  return res.json();
}

function switchView(viewId) {
  state.activeView = viewId;
  document.querySelectorAll(".view-panel").forEach((p) => {
    p.classList.toggle("active", p.id === `view-${viewId}`);
  });
  document.querySelectorAll("[data-view]").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.view === viewId);
  });

  if (viewId === "overview") loadOverview();
  if (viewId === "new-scan" || viewId === "scan-history") loadScans();
  if (viewId === "assets") loadAssets();
  if (viewId === "findings") loadFindings();
  if (viewId === "reports") loadScans();
  if (viewId === "feeds") loadFeedStatus();
}

function renderBreakdownDonut() {
  const d = state.dashboard;
  if (!d) return;
  const map = d.breakdowns[state.breakdownTab] || {};
  const entries = Object.entries(map).filter(([, val]) => val > 0);
  const total = entries.reduce((acc, [, v]) => acc + v, 0);
  const colors = ["#ef4444", "#f59e0b", "#00b4d8", "#10b981", "#8b5cf6", "#64748b"];

  const svgEl = document.getElementById("breakdown-donut-svg");
  const legendEl = document.getElementById("breakdown-legend");
  if (!total) {
    svgEl.innerHTML = `<circle cx="60" cy="60" r="44" fill="none" stroke="#1c2940" stroke-width="14"></circle>
      <text x="60" y="64" text-anchor="middle" fill="#64748b" font-size="12">No data</text>`;
    legendEl.innerHTML = `<span class="kpi-sub">Run or upload a scan to populate breakdown.</span>`;
    return;
  }

  const r = 44;
  const circ = 2 * Math.PI * r;
  let offset = 0;
  let circles = "";
  let legendHtml = "";

  entries.forEach(([label, count], idx) => {
    const frac = count / total;
    const dash = frac * circ;
    const color = colors[idx % colors.length];
    circles += `<circle cx="60" cy="60" r="${r}" fill="none" stroke="${color}" stroke-width="14"
      stroke-dasharray="${dash} ${circ - dash}" stroke-dashoffset="${-offset}"
      transform="rotate(-90 60 60)"></circle>`;
    offset += dash;
    legendHtml += `<div style="display:flex;justify-content:space-between;font-size:12px;margin-bottom:4px;">
      <span><span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:${color};margin-right:6px;"></span>${escapeHtml(label)}</span>
      <strong class="tabular">${count}</strong>
    </div>`;
  });

  svgEl.innerHTML = `${circles}
    <text x="60" y="57" text-anchor="middle" fill="#f1f5f9" font-size="16" font-weight="700">${total}</text>
    <text x="60" y="72" text-anchor="middle" fill="#94a3b8" font-size="9">TOTAL</text>`;
  legendEl.innerHTML = legendHtml;
}

function renderBarList(containerId, items, labelKey, countKey) {
  const el = document.getElementById(containerId);
  if (!items || !items.length) {
    el.innerHTML = `<div class="kpi-sub">No telemetry recorded yet.</div>`;
    return;
  }
  const maxVal = Math.max(...items.map((i) => i[countKey]), 1);
  el.innerHTML = items
    .map((item) => {
      const pct = Math.round((item[countKey] / maxVal) * 100);
      return `<div class="bar-row">
        <span class="mono" title="${escapeHtml(item[labelKey])}" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(item[labelKey])}</span>
        <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
        <strong class="tabular" style="text-align:right">${item[countKey]}</strong>
      </div>`;
    })
    .join("");
}

async function loadHealth() {
  try {
    const h = await apiJson("/api/v1/health");
    const pill = document.getElementById("nmap-pill");
    pill.textContent = h.nmap_available ? "Nmap: Ready" : "Nmap: Upload Mode (Binary Missing)";
    pill.className = h.nmap_available ? "pill-status ok" : "pill-status warn";
    document.getElementById("scope-chip").textContent = h.unrestricted_targets
      ? "Any IP / Subnet"
      : (h.allowed_cidrs.length ? h.allowed_cidrs.join(", ") : "Private Space Only");
  } catch (err) {
    showToast(`Health check error: ${err.message}`, true);
  }
}

async function loadOverview() {
  try {
    const d = await apiJson("/api/v1/dashboard/summary");
    state.dashboard = d;
    const k = d.kpis;
    document.getElementById("kpi-hosts").textContent = k.hosts_up;
    document.getElementById("kpi-ports").textContent = k.open_ports;
    document.getElementById("kpi-findings").textContent = k.active_findings;
    document.getElementById("kpi-remediated").textContent = k.remediated_findings;

    document.getElementById("kpi-ports-delta").textContent =
      k.new_ports_delta ? `+${k.new_ports_delta} new` : `${k.closed_ports_delta} closed`;
    document.getElementById("kpi-findings-delta").textContent = `${k.kev_count} KEV`;
    document.getElementById("kpi-remediated-delta").textContent =
      k.remediated_delta ? `+${k.remediated_delta} fixed` : "baseline";

    document.getElementById("funnel-raw").textContent = d.funnel.raw_detections;
    document.getElementById("funnel-dedup").textContent = d.funnel.deduplicated_findings;
    document.getElementById("funnel-crit").textContent = d.funnel.critical_or_kev;

    renderBreakdownDonut();
    renderBarList("ports-telemetry", d.telemetry.top_ports, "port", "count");
    renderBarList("services-telemetry", d.telemetry.top_services, "service", "count");

    const headEl = document.getElementById("headline-cves");
    if (!d.headline_cves.length) {
      headEl.innerHTML = `<div class="card"><div class="kpi-sub">No correlated CVEs yet. Seed Demo Lab Intel and upload an Nmap XML scan to populate.</div></div>`;
    } else {
      headEl.innerHTML = d.headline_cves
        .map(
          (c) => `<div class="card headline-card">
            <div>
              <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;">
                <span class="headline-cve mono">${escapeHtml(c.cve_id)}</span>
                ${c.is_kev ? `<span class="badge badge-KEV">KEV</span>` : `<span class="badge badge-${escapeHtml(c.risk_tier)}">${escapeHtml(c.risk_tier)}</span>`}
              </div>
              <div class="headline-count tabular" style="margin-top:6px;">${c.affected_host_count} <span style="font-size:12px;color:#94a3b8;font-weight:400;">Host(s)</span></div>
            </div>
            <div class="kpi-sub">
              Score: <strong>${c.composite_risk_score}</strong> · CVSS: ${c.cvss_v3_score ?? "N/A"} · EPSS: ${c.epss_score != null ? (c.epss_score * 100).toFixed(1) + "%" : "N/A"}
            </div>
          </div>`
        )
        .join("");
    }
  } catch (err) {
    showToast(`Failed to load dashboard: ${err.message}`, true);
  }
}

async function loadScans() {
  try {
    const scans = await apiJson("/api/v1/scans");
    state.scans = scans;

    const baselineSelects = [
      document.getElementById("live-baseline-select"),
      document.getElementById("upload-baseline-select"),
    ];
    baselineSelects.forEach((sel) => {
      if (!sel) return;
      const completed = scans.filter((s) => s.status === "completed");
      sel.innerHTML = `<option value="">Auto (Latest Completed Scan)</option>` +
        completed.map((s) => `<option value="${s.id}">#${s.id} - ${escapeHtml(s.name)}</option>`).join("");
    });

    const activeScans = scans.filter(
      (s) => s.status === "pending" || s.status === "running"
    );
    const banner = document.getElementById("active-scan-banner");
    if (activeScans.length) {
      const active = activeScans[0];
      const pct = active.progress_percent ?? 0;
      document.getElementById("active-scan-label").textContent =
        `Scan #${active.id} (${active.name}) — ${active.status_message || active.status}`;
      document.getElementById("active-scan-pct").textContent = `${pct}%`;
      document.getElementById("active-scan-bar").style.width = `${pct}%`;
      banner.style.display = "block";
      state.hadActiveScans = true;
      if (state.pollTimer) clearTimeout(state.pollTimer);
      state.pollTimer = setTimeout(loadScans, 2000);
    } else {
      banner.style.display = "none";
      if (state.hadActiveScans) {
        state.hadActiveScans = false;
        const latest = scans[0];
        if (latest) {
          showToast(
            latest.status === "completed"
              ? `Scan #${latest.id} completed (${latest.summary_json?.deduplicated_findings ?? 0} findings).`
              : `Scan #${latest.id} failed: ${latest.error_message || "see scan history"}`,
            latest.status !== "completed"
          );
        }
        loadOverview();
        if (state.activeView === "assets") loadAssets();
        if (state.activeView === "findings") loadFindings();
      }
    }

    const tbody = document.getElementById("scans-table-body");
    if (!scans.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="kpi-sub">No scans executed or uploaded yet.</td></tr>`;
    } else {
      tbody.innerHTML = scans
        .map((s) => {
          const sum = s.summary_json || {};
          const pct = s.progress_percent ?? (s.status === "completed" ? 100 : 0);
          const isRunning = s.status === "pending" || s.status === "running";
          const statusNote = s.status === "failed"
            ? (s.error_message || s.status_message || "Failed")
            : (s.status_message || "");
          const startedText = formatDateTime(s.started_at);
          const completedSub = s.completed_at
            ? `Done: ${formatDateTime(s.completed_at)}`
            : "In progress";
          return `<tr>
            <td class="mono">#${s.id}</td>
            <td><strong>${escapeHtml(s.name)}</strong><br/><span class="kpi-sub mono">${escapeHtml(s.target_spec)}</span></td>
            <td class="tabular">${escapeHtml(startedText)}<br/><span class="kpi-sub">${escapeHtml(completedSub)}</span></td>
            <td>${escapeHtml(s.source_type)} · ${escapeHtml(s.profile)}</td>
            <td>
              <span class="badge ${s.status === "completed" ? "badge-LOW" : s.status === "failed" ? "badge-CRITICAL" : "badge-MEDIUM"}">${escapeHtml(s.status)} (${pct}%)</span>
              ${isRunning ? `<div class="progress-track" style="margin-top:5px;width:130px;"><div class="progress-fill" style="width:${pct}%"></div></div>` : ""}
              ${statusNote ? `<div class="kpi-sub" style="max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(statusNote)}">${escapeHtml(statusNote)}</div>` : ""}
            </td>
            <td class="tabular">${sum.hosts_up ?? "-"} hosts / ${sum.open_ports ?? "-"} ports</td>
            <td class="tabular">${sum.deduplicated_findings ?? "-"} CVEs (${sum.remediated_findings ?? 0} remediated)</td>
            <td>
              ${s.status === "completed" ? `<button class="btn btn-sm" onclick="inspectScanDelta(${s.id})">Delta</button>
              <a class="btn btn-sm" href="/api/v1/reports/${s.id}?format=pdf&include_history=false" target="_blank">PDF</a>` : ""}
              ${s.status !== "running" ? `<button class="btn btn-sm btn-danger" onclick="deleteScan(${s.id}, '${escapeHtml(s.name)}')">Delete</button>` : ""}
            </td>
          </tr>`;
        })
        .join("");
    }

    renderReportsTable();
  } catch (err) {
    showToast(`Failed to load scans: ${err.message}`, true);
  }
}

async function loadAssets() {
  try {
    const q = document.getElementById("global-search").value.trim();
    const url = q ? `/api/v1/assets?search=${encodeURIComponent(q)}` : "/api/v1/assets";
    const assets = await apiJson(url);
    state.assets = assets;

    const tbody = document.getElementById("assets-table-body");
    if (!assets.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="kpi-sub">No discovered assets match your filter.</td></tr>`;
      return;
    }
    const maxPorts = Math.max(...assets.map((a) => a.open_port_count), 1);
    tbody.innerHTML = assets
      .map((a) => {
        const pct = Math.round((a.open_port_count / maxPorts) * 100);
        return `<tr>
          <td class="mono"><strong>${escapeHtml(a.ip_address)}</strong></td>
          <td>${escapeHtml(a.hostname || "-")}</td>
          <td>${escapeHtml(a.os_family || "Unknown")}</td>
          <td>
            <div class="inline-gauge">
              <div class="inline-gauge-track"><div class="inline-gauge-fill" style="width:${pct}%"></div></div>
              <strong class="tabular">${a.open_port_count}</strong>
            </div>
          </td>
          <td class="tabular">${a.active_finding_count} (${a.kev_count} KEV)</td>
          <td class="tabular"><strong>${a.latest_risk_score.toFixed(1)}</strong> / 100</td>
          <td>
            <button class="btn btn-sm" onclick="inspectAsset(${a.id})">Inspect</button>
            <button class="btn btn-sm btn-danger" onclick="deleteAsset(${a.id}, '${escapeHtml(a.ip_address)}')">Delete</button>
          </td>
        </tr>`;
      })
      .join("");
  } catch (err) {
    showToast(`Failed to load assets: ${err.message}`, true);
  }
}

async function loadFindings() {
  try {
    const params = new URLSearchParams();
    const q = document.getElementById("global-search").value.trim();
    if (q) params.set("search", q);
    if (state.findingTab === "NEW") params.set("lifecycle_status", "NEW");
    if (state.findingTab === "REMEDIATED") params.set("lifecycle_status", "REMEDIATED");
    if (state.findingTab === "KEV") params.set("kev_only", "true");

    const rows = await apiJson(`/api/v1/findings?${params.toString()}`);
    state.findings = rows;

    const tbody = document.getElementById("findings-table-body");
    if (!rows.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="kpi-sub">No findings match the active tab/search filter.</td></tr>`;
      return;
    }
    tbody.innerHTML = rows
      .map(
        (f) => `<tr>
          <td><span class="badge badge-${escapeHtml(f.risk_tier)}">${escapeHtml(f.risk_tier)}</span> <strong class="tabular">${f.composite_risk_score.toFixed(1)}</strong></td>
          <td class="mono"><strong>${escapeHtml(f.cve_id)}</strong> ${f.is_kev ? `<span class="badge badge-KEV">KEV</span>` : ""}</td>
          <td class="mono">${escapeHtml(f.ip_address)}:${f.port}/${escapeHtml(f.protocol)}</td>
          <td>${escapeHtml(f.service_name || "-")}</td>
          <td>${(f.sources || []).map((s) => `<span class="badge badge-SRC">${escapeHtml(s)}</span>`).join("")}</td>
          <td><span class="badge badge-${escapeHtml(f.lifecycle_status)}">${escapeHtml(f.lifecycle_status)}</span></td>
          <td>
            <button class="btn btn-sm" onclick="inspectFinding(${f.id})">Details</button>
            <button class="btn btn-sm btn-danger" onclick="deleteFinding(${f.id}, '${escapeHtml(f.cve_id)}')">Delete</button>
          </td>
        </tr>`
      )
      .join("");
  } catch (err) {
    showToast(`Failed to load findings: ${err.message}`, true);
  }
}

async function loadFeedStatus() {
  try {
    const st = await apiJson("/api/v1/feeds/status");
    document.getElementById("feed-cached-cves").textContent = st.cached_cves;
    document.getElementById("feed-kev-cves").textContent = st.cached_kev_cves;
    document.getElementById("feed-cpe-keys").textContent = st.cached_cpe_queries;

    const tbody = document.getElementById("feed-logs-body");
    tbody.innerHTML = st.recent_logs.length
      ? st.recent_logs
          .map(
            (l) => `<tr>
              <td class="mono">${escapeHtml(l.source)}</td>
              <td><span class="badge ${l.status === "success" ? "badge-LOW" : "badge-CRITICAL"}">${escapeHtml(l.status)}</span></td>
              <td class="tabular">${l.records_updated}</td>
              <td>${escapeHtml(l.details || "")}</td>
            </tr>`
          )
          .join("")
      : `<tr><td colspan="4" class="kpi-sub">No threat-feed sync logs yet.</td></tr>`;
  } catch (err) {
    showToast(`Failed to load feed status: ${err.message}`, true);
  }
}

function openModal(title, htmlBody) {
  document.getElementById("modal-title").textContent = title;
  document.getElementById("modal-body").innerHTML = htmlBody;
  document.getElementById("detail-modal").classList.add("open");
}

function closeModal() {
  document.getElementById("detail-modal").classList.remove("open");
}

async function inspectAsset(assetId) {
  try {
    const data = await apiJson(`/api/v1/assets/${assetId}`);
    const a = data.asset;
    const svcs = data.services
      .map(
        (s) => `<tr>
          <td class="mono">${s.port}/${escapeHtml(s.protocol)}</td>
          <td>${escapeHtml(s.service_name || "-")}</td>
          <td>${escapeHtml(s.product || "")} ${escapeHtml(s.version || "")}</td>
          <td class="mono" style="font-size:11px;">${escapeHtml(s.cpe_23 || "-")}</td>
        </tr>`
      )
      .join("");
    openModal(
      `Host Attack Surface: ${a.ip_address}`,
      `<p class="page-subtitle">Hostname: ${escapeHtml(a.hostname || "-")} | Device: ${escapeHtml(a.device_type || "Unknown")} | Vendor: ${escapeHtml(a.mac_vendor || a.os_vendor || "Unknown")}</p>
      <p class="page-subtitle">MAC: <span class="mono">${escapeHtml(a.mac_address || "N/A")}</span> | OS: ${escapeHtml(a.os_family || "Unknown")} | Risk Score: <strong>${a.latest_risk_score.toFixed(1)}</strong></p>
      <table class="data-table"><thead><tr><th>Port</th><th>Service</th><th>Product / Version</th><th>CPE 2.3</th></tr></thead><tbody>${svcs || "<tr><td colspan='4'>No services observed</td></tr>"}</tbody></table>`
    );
  } catch (err) {
    showToast(err.message, true);
  }
}

function inspectFinding(findingId) {
  const f = state.findings.find((x) => x.id === findingId);
  if (!f) return;
  openModal(
    `${f.cve_id} on ${f.ip_address}:${f.port}`,
    `<p><span class="badge badge-${escapeHtml(f.risk_tier)}">${escapeHtml(f.risk_tier)}</span> Score: <strong>${f.composite_risk_score.toFixed(1)}/100</strong> · CVSS: ${f.cvss_v3_score ?? "N/A"} · EPSS: ${f.epss_score != null ? (f.epss_score * 100).toFixed(2) + "%" : "N/A"}</p>
    <p>${escapeHtml(f.description || "No description cached.")}</p>
    <div class="card" style="margin-top:10px;"><div class="card-title">Remediation Guidance</div><div>${escapeHtml(f.remediation_note)}</div></div>`
  );
}

async function inspectScanDelta(scanId) {
  try {
    const delta = await apiJson(`/api/v1/scans/${scanId}/delta`);
    openModal(
      `Historical Delta: Scan #${delta.scan_id} vs Baseline #${delta.baseline_scan_id}`,
      `<div class="kpi-grid" style="grid-template-columns:repeat(3,1fr);">
        <div class="card"><div class="card-title">New Ports</div><div class="kpi-value">${delta.new_ports.length}</div></div>
        <div class="card"><div class="card-title">Closed Ports</div><div class="kpi-value" style="color:#34d399;">${delta.closed_ports.length}</div></div>
        <div class="card"><div class="card-title">Remediated CVEs</div><div class="kpi-value" style="color:#34d399;">${delta.remediated_findings.length}</div></div>
      </div>
      <p><strong>Newly Opened Ports:</strong> ${delta.new_ports.map((p) => `${p.ip_address}:${p.port}`).join(", ") || "None"}</p>
      <p><strong>Closed Ports:</strong> ${delta.closed_ports.map((p) => `${p.ip_address}:${p.port}`).join(", ") || "None"}</p>
      <p><strong>New CVEs:</strong> ${delta.new_findings.map((f) => `${f.cve_id} (${f.ip_address}:${f.port})`).join(", ") || "None"}</p>
      <p><strong>Remediated CVEs:</strong> ${delta.remediated_findings.map((f) => `${f.cve_id} (${f.ip_address}:${f.port})`).join(", ") || "None"}</p>`
    );
  } catch (err) {
    showToast(err.message, true);
  }
}

async function deleteScan(scanId, scanName) {
  if (!confirm(`Delete Scan #${scanId} (${scanName}) and its report data?`)) return;
  try {
    await apiJson(`/api/v1/scans/${scanId}`, { method: "DELETE" });
    showToast(`Deleted Scan #${scanId}.`);
    await Promise.all([loadScans(), loadOverview(), loadAssets(), loadFindings()]);
  } catch (err) {
    showToast(err.message, true);
  }
}

async function deleteAsset(assetId, ipAddress) {
  if (!confirm(`Delete Asset ${ipAddress} and its attack-surface findings?`)) return;
  try {
    await apiJson(`/api/v1/assets/${assetId}`, { method: "DELETE" });
    showToast(`Removed asset ${ipAddress} from inventory.`);
    await Promise.all([loadAssets(), loadOverview(), loadFindings()]);
  } catch (err) {
    showToast(err.message, true);
  }
}

async function deleteFinding(findingId, cveId) {
  if (!confirm(`Delete finding ${cveId}?`)) return;
  try {
    await apiJson(`/api/v1/findings/${findingId}`, { method: "DELETE" });
    showToast(`Deleted finding ${cveId}.`);
    await Promise.all([loadFindings(), loadOverview(), loadAssets()]);
  } catch (err) {
    showToast(err.message, true);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("[data-view]").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });

  document.querySelectorAll("[data-breakdown]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.breakdownTab = btn.dataset.breakdown;
      document.querySelectorAll("[data-breakdown]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      renderBreakdownDonut();
    });
  });

  document.querySelectorAll("[data-finding-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.findingTab = btn.dataset.findingTab;
      document.querySelectorAll("[data-finding-tab]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      loadFindings();
    });
  });

  document.getElementById("global-search").addEventListener("input", () => {
    if (state.activeView === "assets") loadAssets();
    if (state.activeView === "findings") loadFindings();
  });

  document.getElementById("refresh-all-btn").addEventListener("click", () => {
    loadHealth();
    switchView(state.activeView);
    showToast("Dashboard telemetry refreshed.");
  });

  document.getElementById("live-scan-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const body = {
      name: document.getElementById("live-name").value,
      target_spec: document.getElementById("live-target").value,
      profile: document.getElementById("live-profile").value,
      baseline_scan_id: document.getElementById("live-baseline-select").value
        ? Number(document.getElementById("live-baseline-select").value)
        : null,
      allow_remote_intel: document.getElementById("live-remote-intel").checked,
    };
    try {
      const job = await apiJson("/api/v1/scans", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      showToast(`Scan #${job.id} queued in background.`);
      switchView("scan-history");
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("upload-scan-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const formData = new FormData();
    const fileInput = document.getElementById("upload-file");
    if (!fileInput.files.length) return;
    formData.append("file", fileInput.files[0]);
    formData.append("name", document.getElementById("upload-name").value);
    const baseVal = document.getElementById("upload-baseline-select").value;
    if (baseVal) formData.append("baseline_scan_id", baseVal);
    formData.append(
      "allow_remote_intel",
      document.getElementById("upload-remote-intel").checked ? "true" : "false"
    );
    try {
      const job = await apiJson("/api/v1/scans/upload", {
        method: "POST",
        body: formData,
      });
      showToast(`Ingested Scan #${job.id}: ${job.summary_json?.deduplicated_findings ?? 0} findings correlated.`);
      switchView("overview");
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("seed-demo-btn").addEventListener("click", async () => {
    try {
      const res = await apiJson("/api/v1/feeds/seed-demo", { method: "POST" });
      showToast(`Seeded ${res.cves_seeded} offline lab CVEs into SQLite.`);
      loadFeedStatus();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("sync-kev-btn").addEventListener("click", async () => {
    try {
      const res = await apiJson("/api/v1/feeds/sync-kev", { method: "POST" });
      showToast(res.details || "CISA KEV synced.");
      loadFeedStatus();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("modal-close-btn").addEventListener("click", closeModal);
  document.getElementById("report-include-history")?.addEventListener("change", renderReportsTable);

  document.getElementById("clear-scans-btn")?.addEventListener("click", async () => {
    if (!confirm("Clear ALL scan history, reports, assets, and findings? Cached threat feeds will be kept.")) return;
    try {
      const res = await apiJson("/api/v1/scans", { method: "DELETE" });
      showToast(`Cleared ${res.deleted_scans} scan(s) and all scanned data.`);
      await Promise.all([loadScans(), loadOverview(), loadAssets(), loadFindings()]);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("clear-assets-btn")?.addEventListener("click", async () => {
    if (!confirm("Clear ALL discovered assets and findings from the attack-surface inventory?")) return;
    try {
      const res = await apiJson("/api/v1/assets", { method: "DELETE" });
      showToast(`Cleared ${res.deleted_assets} asset(s) from inventory.`);
      await Promise.all([loadAssets(), loadOverview(), loadFindings()]);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  loadHealth();
  loadOverview();
  loadScans();
});
