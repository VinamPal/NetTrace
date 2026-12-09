const state = {
  activeView: "overview",
  breakdownTab: "by_severity",
  findingTab: "ALL",
  findingTier: null,
  overviewScanId: "",
  dashboard: null,
  scans: [],
  assets: [],
  findings: [],
  pollTimer: null,
  hadActiveScans: false,
  activeScanId: null,
  scansPollSeq: 0,
  activeMenuTrigger: null,
};

const KEBAB_ICON_SVG = `<svg width="14" height="14" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true"><circle cx="3" cy="8" r="1.5"/><circle cx="8" cy="8" r="1.5"/><circle cx="13" cy="8" r="1.5"/></svg>`;

function getActionPopover() {
  let pop = document.getElementById("action-popover");
  if (!pop) {
    pop = document.createElement("div");
    pop.id = "action-popover";
    pop.className = "action-popover";
    pop.setAttribute("role", "menu");
    document.body.appendChild(pop);
  }
  return pop;
}

function closeActionPopover() {
  const pop = document.getElementById("action-popover");
  if (pop) {
    pop.classList.remove("open");
    pop.innerHTML = "";
  }
  if (state.activeMenuTrigger) {
    state.activeMenuTrigger.setAttribute("aria-expanded", "false");
    state.activeMenuTrigger = null;
  }
}

function toggleRowMenu(event, kind, id) {
  event.stopPropagation();
  const trigger = event.currentTarget;
  if (state.activeMenuTrigger === trigger) {
    closeActionPopover();
    return;
  }
  closeActionPopover();

  let item = null;
  let displayName = `#${id}`;
  if (kind === "scan" || kind === "report") {
    item = state.scans.find((s) => s.id === id);
    displayName = item ? `Scan #${item.id} (${item.name})` : `Scan #${id}`;
  } else if (kind === "asset") {
    item = state.assets.find((a) => a.id === id);
    displayName = item ? item.ip_address : `Asset #${id}`;
  } else if (kind === "finding") {
    item = state.findings.find((f) => f.id === id);
    displayName = item ? `${item.cve_id} (${item.ip_address}:${item.port})` : `Finding #${id}`;
  }
  if (!item) return;

  const isArchived = Boolean(item.is_archived);
  const pop = getActionPopover();
  pop.innerHTML = "";

  const archiveBtn = document.createElement("button");
  archiveBtn.type = "button";
  archiveBtn.className = "action-item";
  archiveBtn.textContent = isArchived ? "Unarchive" : "Archive";
  archiveBtn.addEventListener("click", () => {
    closeActionPopover();
    toggleArchiveItem(kind === "report" ? "scan" : kind, id, displayName, isArchived);
  });
  pop.appendChild(archiveBtn);

  const divider = document.createElement("div");
  divider.className = "action-divider";
  pop.appendChild(divider);

  const delBtn = document.createElement("button");
  delBtn.type = "button";
  delBtn.className = "action-item danger";
  delBtn.textContent = "Delete permanently";
  delBtn.addEventListener("click", () => {
    closeActionPopover();
    deleteItemByKind(kind === "report" ? "scan" : kind, id, displayName);
  });
  pop.appendChild(delBtn);

  pop.classList.add("open");
  trigger.setAttribute("aria-expanded", "true");
  state.activeMenuTrigger = trigger;

  const rect = trigger.getBoundingClientRect();
  const popRect = pop.getBoundingClientRect();
  const left = Math.max(12, Math.min(rect.right - popRect.width, window.innerWidth - popRect.width - 12));
  const fitsBelow = rect.bottom + 6 + popRect.height <= window.innerHeight - 12;
  const top = fitsBelow ? rect.bottom + 6 : Math.max(12, rect.top - popRect.height - 6);
  pop.style.left = `${Math.round(left)}px`;
  pop.style.top = `${Math.round(top)}px`;
}

function syncFindingTabsUi() {
  document.querySelectorAll("[data-finding-tab]").forEach((b) => {
    b.classList.toggle("active", b.dataset.findingTab === state.findingTab);
  });
  const chip = document.getElementById("finding-tier-chip");
  if (chip) {
    if (state.findingTier) {
      chip.textContent = `Tier: ${state.findingTier} ×`;
      chip.style.display = "inline-flex";
    } else {
      chip.style.display = "none";
    }
  }
}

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
  const showArchived = Boolean(document.getElementById("reports-show-archived")?.checked);
  const done = state.scans.filter(
    (s) => s.status === "completed" && (showArchived || !s.is_archived)
  );
  repEl.innerHTML = done.length
    ? done
        .map(
          (s) => `<tr class="${s.is_archived ? "row-archived" : ""}">
            <td class="mono">#${s.id}</td>
            <td>${escapeHtml(s.name)} ${s.is_archived ? `<span class="badge badge-ARCHIVED">ARCHIVED</span>` : ""}</td>
            <td class="tabular">${escapeHtml(formatDateTime(s.started_at))}</td>
            <td class="mono">${escapeHtml(s.target_spec)}</td>
            <td>
              <div class="action-cell">
                <a class="btn btn-sm" href="/api/v1/reports/${s.id}?format=html&include_history=${includeHist}" target="_blank">Preview HTML</a>
                <a class="btn btn-sm btn-primary" href="/api/v1/reports/${s.id}?format=pdf&include_history=${includeHist}" target="_blank">Download PDF</a>
                <a class="btn btn-sm" href="/api/v1/reports/${s.id}?format=json&include_history=${includeHist}" target="_blank">JSON</a>
                <button type="button" class="kebab-btn" aria-label="More report actions" aria-expanded="false" onclick="toggleRowMenu(event, 'report', ${s.id})">${KEBAB_ICON_SVG}</button>
              </div>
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
  closeActionPopover();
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
  if (viewId === "findings") {
    syncFindingTabsUi();
    loadFindings();
  }
  if (viewId === "reports") loadScans();
  if (viewId === "feeds") loadFeedStatus();
}

function drillDownBreakdown(label) {
  if (state.breakdownTab === "by_severity") {
    state.findingTab = "ALL";
    state.findingTier = label;
    syncFindingTabsUi();
    switchView("findings");
    return;
  }
  if (state.breakdownTab === "by_os") {
    document.getElementById("global-search").value = label === "Unknown" ? "" : label;
    switchView("assets");
    return;
  }
  if (state.breakdownTab === "by_lifecycle") {
    state.findingTier = null;
    if (label === "NEW") state.findingTab = "NEW";
    else if (label === "REMEDIATED") state.findingTab = "REMEDIATED";
    else state.findingTab = "ALL";
    syncFindingTabsUi();
    switchView("findings");
  }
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
    const pct = Math.round(frac * 100);
    const color = colors[idx % colors.length];
    circles += `<circle class="donut-slice" data-slice-idx="${idx}" data-slice-label="${escapeHtml(label)}"
      cx="60" cy="60" r="${r}" fill="none" stroke="${color}" stroke-width="14"
      stroke-dasharray="${dash} ${circ - dash}" stroke-dashoffset="${-offset}"
      transform="rotate(-90 60 60)"></circle>`;
    offset += dash;
    legendHtml += `<div class="legend-row-interactive" role="button" tabindex="0" data-slice-idx="${idx}" data-slice-label="${escapeHtml(label)}" title="Click to drill down into ${escapeHtml(label)}">
      <span><span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:${color};margin-right:6px;"></span>${escapeHtml(label)}</span>
      <strong class="tabular">${count} <span class="kpi-sub">(${pct}%)</span></strong>
    </div>`;
  });

  svgEl.innerHTML = `${circles}
    <text id="donut-center-val" x="60" y="57" text-anchor="middle" fill="#f1f5f9" font-size="16" font-weight="700">${total}</text>
    <text id="donut-center-label" x="60" y="72" text-anchor="middle" fill="#94a3b8" font-size="9">TOTAL</text>`;
  legendEl.innerHTML = legendHtml;

  const setHighlight = (idx) => {
    svgEl.querySelectorAll(".donut-slice").forEach((el) => {
      const match = Number(el.dataset.sliceIdx) === idx;
      el.classList.toggle("highlighted", match);
      el.style.opacity = idx === null || match ? "1" : "0.35";
    });
    legendEl.querySelectorAll(".legend-row-interactive").forEach((el) => {
      el.classList.toggle("highlighted", Number(el.dataset.sliceIdx) === idx);
    });
    const valEl = document.getElementById("donut-center-val");
    const lblEl = document.getElementById("donut-center-label");
    if (!valEl || !lblEl) return;
    if (idx === null) {
      valEl.textContent = String(total);
      lblEl.textContent = "TOTAL";
    } else {
      const [lbl, cnt] = entries[idx];
      const pct = Math.round((cnt / total) * 100);
      valEl.textContent = String(cnt);
      lblEl.textContent = `${lbl.slice(0, 10).toUpperCase()} · ${pct}%`;
    }
  };

  svgEl.querySelectorAll(".donut-slice").forEach((el) => {
    const idx = Number(el.dataset.sliceIdx);
    const lbl = el.dataset.sliceLabel;
    el.addEventListener("mouseenter", () => setHighlight(idx));
    el.addEventListener("mouseleave", () => setHighlight(null));
    el.addEventListener("click", () => drillDownBreakdown(lbl));
  });

  legendEl.querySelectorAll(".legend-row-interactive").forEach((el) => {
    const idx = Number(el.dataset.sliceIdx);
    const lbl = el.dataset.sliceLabel;
    el.addEventListener("mouseenter", () => setHighlight(idx));
    el.addEventListener("mouseleave", () => setHighlight(null));
    el.addEventListener("click", () => drillDownBreakdown(lbl));
    el.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        drillDownBreakdown(lbl);
      }
    });
  });
}

async function inspectPortTelemetry(portStr) {
  try {
    const findings = await apiJson("/api/v1/findings?limit=500");
    const matching = findings.filter((f) => `${f.port}/${f.protocol}` === portStr);
    const rowsHtml = matching.length
      ? matching
          .map(
            (f) => `<tr>
              <td class="mono">${escapeHtml(f.ip_address)}</td>
              <td class="mono"><strong>${escapeHtml(f.cve_id)}</strong></td>
              <td>${escapeHtml(f.service_name || "-")}</td>
              <td><span class="badge badge-${escapeHtml(f.risk_tier)}">${escapeHtml(f.risk_tier)}</span></td>
              <td class="tabular">${f.composite_risk_score.toFixed(1)}</td>
            </tr>`
          )
          .join("")
      : `<tr><td colspan="5" class="kpi-sub">Open port ${escapeHtml(portStr)} has no correlated CVEs yet. Inspect Attack Surface hosts for service banners.</td></tr>`;

    openModal(
      `Port Telemetry Drill-Down: ${portStr}`,
      `<p class="page-subtitle">Active correlated vulnerabilities exposing <span class="mono">${escapeHtml(portStr)}</span> across discovered hosts.</p>
      <table class="data-table"><thead><tr><th>Host IP</th><th>CVE ID</th><th>Service</th><th>Tier</th><th>Risk Score</th></tr></thead><tbody>${rowsHtml}</tbody></table>
      <div style="margin-top:12px;display:flex;gap:8px;justify-content:flex-end;">
        <button type="button" class="btn btn-sm" onclick="closeModal();switchView('assets');">Open Attack Surface</button>
      </div>`
    );
  } catch (err) {
    showToast(err.message, true);
  }
}

async function inspectHeadlineCve(cveId) {
  try {
    const rows = await apiJson(`/api/v1/findings?search=${encodeURIComponent(cveId)}&limit=100`);
    const matches = rows.filter((f) => f.cve_id === cveId);
    if (!matches.length) {
      showToast(`No active finding records found for ${cveId}.`, true);
      return;
    }
    const primary = matches[0];
    const hostRows = matches
      .map(
        (f) => `<tr>
          <td class="mono">${escapeHtml(f.ip_address)}:${f.port}/${escapeHtml(f.protocol)}</td>
          <td>${escapeHtml(f.service_name || "-")}</td>
          <td><span class="badge badge-${escapeHtml(f.lifecycle_status)}">${escapeHtml(f.lifecycle_status)}</span></td>
          <td class="tabular">${f.composite_risk_score.toFixed(1)}</td>
        </tr>`
      )
      .join("");

    openModal(
      `${cveId} — Watchlist Intelligence`,
      `<p><span class="badge badge-${escapeHtml(primary.risk_tier)}">${escapeHtml(primary.risk_tier)}</span> ${primary.is_kev ? `<span class="badge badge-KEV">CISA KEV</span>` : ""}
        Score: <strong>${primary.composite_risk_score.toFixed(1)}/100</strong> · CVSS: ${primary.cvss_v3_score ?? "N/A"} · EPSS: ${primary.epss_score != null ? (primary.epss_score * 100).toFixed(2) + "%" : "N/A"}</p>
      <p>${escapeHtml(primary.description || "No description cached.")}</p>
      <div class="card" style="margin:10px 0;"><div class="card-title">Remediation Guidance</div><div>${escapeHtml(primary.remediation_note)}</div></div>
      <div class="card-title">Affected Endpoints (${matches.length})</div>
      <table class="data-table"><thead><tr><th>Host : Port</th><th>Service</th><th>Lifecycle</th><th>Score</th></tr></thead><tbody>${hostRows}</tbody></table>
      <div style="margin-top:12px;display:flex;justify-content:flex-end;">
        <button type="button" class="btn btn-sm btn-primary" onclick="closeModal();document.getElementById('global-search').value='${escapeHtml(cveId)}';state.findingTab='ALL';state.findingTier=null;syncFindingTabsUi();switchView('findings');">Filter in Vulnerabilities</button>
      </div>`
    );
  } catch (err) {
    showToast(err.message, true);
  }
}

function renderBarList(containerId, items, labelKey, countKey, barKind = "") {
  const el = document.getElementById(containerId);
  if (!items || !items.length) {
    el.innerHTML = `<div class="kpi-sub">No telemetry recorded yet.</div>`;
    return;
  }
  const maxVal = Math.max(...items.map((i) => i[countKey]), 1);
  el.innerHTML = items
    .map((item) => {
      const pct = Math.round((item[countKey] / maxVal) * 100);
      const valStr = escapeHtml(item[labelKey]);
      return `<div class="bar-row ${barKind ? "bar-row-interactive" : ""}" ${barKind ? `role="button" tabindex="0" data-bar-kind="${barKind}" data-bar-value="${valStr}" title="Click to drill down into ${valStr}"` : ""}>
        <span class="mono" title="${valStr}" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${valStr}</span>
        <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
        <strong class="tabular" style="text-align:right">${item[countKey]}</strong>
      </div>`;
    })
    .join("");

  if (barKind) {
    el.querySelectorAll(".bar-row-interactive").forEach((row) => {
      const handler = () => {
        const val = row.dataset.barValue;
        if (barKind === "port") {
          inspectPortTelemetry(val);
        } else if (barKind === "service") {
          document.getElementById("global-search").value = val;
          state.findingTab = "ALL";
          state.findingTier = null;
          syncFindingTabsUi();
          switchView("findings");
        }
      };
      row.addEventListener("click", handler);
      row.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          handler();
        }
      });
    });
  }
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
    const query = state.overviewScanId
      ? `?scan_id=${encodeURIComponent(state.overviewScanId)}`
      : "";
    const d = await apiJson(`/api/v1/dashboard/summary${query}`);
    state.dashboard = d;
    const k = d.kpis;
    document.getElementById("kpi-hosts").textContent = k.hosts_up;
    document.getElementById("kpi-ports").textContent = k.open_ports;
    document.getElementById("kpi-findings").textContent = k.active_findings;
    document.getElementById("kpi-remediated").textContent = k.remediated_findings;

    const scopeEl = document.getElementById("kpi-hosts-scope");
    if (scopeEl) {
      scopeEl.textContent = d.latest_scan ? `Scan #${d.latest_scan.id}` : "No Scan";
    }
    const exportBtn = document.getElementById("overview-export-pdf");
    if (exportBtn) {
      const targetId = state.overviewScanId || (d.latest_scan ? d.latest_scan.id : "latest");
      exportBtn.href = `/api/v1/reports/${targetId}?format=pdf&include_history=false`;
      exportBtn.textContent = state.overviewScanId ? `Export Scan #${state.overviewScanId} PDF` : "Export Latest PDF";
    }

    document.getElementById("kpi-ports-delta").textContent =
      k.new_ports_delta ? `+${k.new_ports_delta} new` : `${k.closed_ports_delta} closed`;
    document.getElementById("kpi-findings-delta").textContent = `${k.kev_count} KEV`;
    document.getElementById("kpi-remediated-delta").textContent =
      k.remediated_delta ? `+${k.remediated_delta} fixed` : "baseline";

    document.getElementById("funnel-raw").textContent = d.funnel.raw_detections;
    document.getElementById("funnel-dedup").textContent = d.funnel.deduplicated_findings;
    document.getElementById("funnel-crit").textContent = d.funnel.critical_or_kev;

    renderBreakdownDonut();
    renderBarList("ports-telemetry", d.telemetry.top_ports, "port", "count", "port");
    renderBarList("services-telemetry", d.telemetry.top_services, "service", "count", "service");

    const headEl = document.getElementById("headline-cves");
    if (!d.headline_cves.length) {
      headEl.innerHTML = `<div class="card"><div class="kpi-sub">No correlated CVEs yet. Seed Demo Lab Intel and upload an Nmap XML scan to populate.</div></div>`;
    } else {
      headEl.innerHTML = d.headline_cves
        .map(
          (c) => `<div class="card headline-card headline-card-interactive" role="button" tabindex="0" title="Click to inspect ${escapeHtml(c.cve_id)} endpoints & remediation" onclick="inspectHeadlineCve('${escapeHtml(c.cve_id)}')" onkeydown="if(event.key==='Enter'||event.key===' '){event.preventDefault();inspectHeadlineCve('${escapeHtml(c.cve_id)}');}">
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
  const reqSeq = ++state.scansPollSeq;
  try {
    const showHistArchived = Boolean(document.getElementById("history-show-archived")?.checked);
    const showRepArchived = Boolean(document.getElementById("reports-show-archived")?.checked);
    const includeArchived =
      state.activeView === "reports"
        ? showRepArchived
        : state.activeView === "scan-history"
          ? showHistArchived
          : showHistArchived || showRepArchived;

    const scans = await apiJson(`/api/v1/scans?include_archived=${includeArchived ? "true" : "false"}`);
    if (reqSeq !== state.scansPollSeq) return;
    state.scans = scans;

    const activeCompleted = scans.filter((s) => s.status === "completed" && !s.is_archived);
    const baselineSelects = [
      document.getElementById("live-baseline-select"),
      document.getElementById("upload-baseline-select"),
    ];
    baselineSelects.forEach((sel) => {
      if (!sel) return;
      sel.innerHTML = `<option value="">Auto (Latest Completed Scan)</option>` +
        activeCompleted.map((s) => `<option value="${s.id}">#${s.id} - ${escapeHtml(s.name)}</option>`).join("");
    });

    const overviewSelect = document.getElementById("overview-scan-select");
    if (overviewSelect) {
      const prev = state.overviewScanId;
      overviewSelect.innerHTML = `<option value="">Latest Active Scan</option>` +
        activeCompleted
          .map((s) => `<option value="${s.id}">#${s.id} — ${escapeHtml(s.name)} (${escapeHtml(s.target_spec)})</option>`)
          .join("");
      const stillExists = activeCompleted.some((s) => String(s.id) === String(prev));
      state.overviewScanId = stillExists ? String(prev) : "";
      overviewSelect.value = state.overviewScanId;
    }

    const activeScans = scans.filter(
      (s) => s.status === "pending" || s.status === "running"
    );
    const banner = document.getElementById("active-scan-banner");
    const stopBannerBtn = document.getElementById("stop-active-scan-btn");
    if (activeScans.length) {
      const active = activeScans[0];
      state.activeScanId = active.id;
      const pct = active.progress_percent ?? 0;
      document.getElementById("active-scan-label").textContent =
        `Scan #${active.id} (${active.name}) — ${active.status_message || active.status}`;
      document.getElementById("active-scan-pct").textContent = `${pct}%`;
      document.getElementById("active-scan-bar").style.width = `${pct}%`;
      if (stopBannerBtn) {
        stopBannerBtn.disabled = false;
        stopBannerBtn.textContent = "Stop Scan";
        stopBannerBtn.dataset.scanId = String(active.id);
      }
      banner.style.display = "block";
      state.hadActiveScans = true;
      if (state.pollTimer) clearTimeout(state.pollTimer);
      state.pollTimer = setTimeout(loadScans, 2000);
    } else {
      state.activeScanId = null;
      banner.style.display = "none";
      if (state.hadActiveScans) {
        state.hadActiveScans = false;
        const latest = scans[0];
        if (latest) {
          if (latest.status === "stopped") {
            showToast(`Scan #${latest.id} stopped by user.`, false);
          } else {
            showToast(
              latest.status === "completed"
                ? `Scan #${latest.id} completed (${latest.summary_json?.deduplicated_findings ?? 0} findings).`
                : `Scan #${latest.id} failed: ${latest.error_message || "see scan history"}`,
              latest.status !== "completed"
            );
          }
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
          const statusBadgeClass =
            s.status === "completed"
              ? "badge-LOW"
              : s.status === "failed"
                ? "badge-CRITICAL"
                : s.status === "stopped"
                  ? "badge-STOPPED"
                  : "badge-MEDIUM";
          const statusNote = s.status === "failed"
            ? (s.error_message || s.status_message || "Failed")
            : (s.status_message || "");
          const startedText = formatDateTime(s.started_at);
          const completedSub = s.completed_at
            ? `${s.status === "stopped" ? "Stopped" : "Done"}: ${formatDateTime(s.completed_at)}`
            : "In progress";
          return `<tr class="${s.is_archived ? "row-archived" : ""}">
            <td class="mono">#${s.id}</td>
            <td>
              <strong>${escapeHtml(s.name)}</strong> ${s.is_archived ? `<span class="badge badge-ARCHIVED">ARCHIVED</span>` : ""}
              <br/><span class="kpi-sub mono">${escapeHtml(s.target_spec)}</span>
            </td>
            <td class="tabular">${escapeHtml(startedText)}<br/><span class="kpi-sub">${escapeHtml(completedSub)}</span></td>
            <td>${escapeHtml(s.source_type)} · ${escapeHtml(s.profile)}</td>
            <td>
              <span class="badge ${statusBadgeClass}">${escapeHtml(s.status)} (${pct}%)</span>
              ${isRunning ? `<div class="progress-track" style="margin-top:5px;width:130px;"><div class="progress-fill" style="width:${pct}%"></div></div>` : ""}
              ${statusNote ? `<div class="kpi-sub" style="max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(statusNote)}">${escapeHtml(statusNote)}</div>` : ""}
            </td>
            <td class="tabular">${sum.hosts_up ?? "-"} hosts / ${sum.open_ports ?? "-"} ports</td>
            <td class="tabular">${sum.deduplicated_findings ?? "-"} CVEs (${sum.remediated_findings ?? 0} remediated)</td>
            <td>
              <div class="action-cell">
                ${s.status === "completed" ? `<button type="button" class="btn btn-sm" onclick="inspectScanDelta(${s.id})">Delta</button>
                <a class="btn btn-sm" href="/api/v1/reports/${s.id}?format=pdf&include_history=false" target="_blank">PDF</a>` : ""}
                ${(s.status === "stopped" || s.status === "failed") && s.source_type === "live_nmap"
                  ? `<button type="button" class="btn btn-sm btn-primary" onclick="resumeScan(${s.id})">Resume</button>`
                  : ""}
                ${isRunning
                  ? `<button type="button" class="btn btn-sm btn-danger" onclick="stopScan(${s.id}, this)">Stop</button>`
                  : `<button type="button" class="kebab-btn" aria-label="More scan actions" aria-expanded="false" onclick="toggleRowMenu(event, 'scan', ${s.id})">${KEBAB_ICON_SVG}</button>`}
              </div>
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
    const params = new URLSearchParams();
    const q = document.getElementById("global-search").value.trim();
    if (q) params.set("search", q);
    if (document.getElementById("assets-show-archived")?.checked) {
      params.set("include_archived", "true");
    }
    const qs = params.toString();
    const assets = await apiJson(qs ? `/api/v1/assets?${qs}` : "/api/v1/assets");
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
        return `<tr class="${a.is_archived ? "row-archived" : ""}">
          <td class="mono"><strong>${escapeHtml(a.ip_address)}</strong> ${a.is_archived ? `<span class="badge badge-ARCHIVED">ARCHIVED</span>` : ""}</td>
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
            <div class="action-cell">
              <button type="button" class="btn btn-sm" onclick="inspectAsset(${a.id})">Inspect</button>
              <button type="button" class="kebab-btn" aria-label="More asset actions" aria-expanded="false" onclick="toggleRowMenu(event, 'asset', ${a.id})">${KEBAB_ICON_SVG}</button>
            </div>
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
    if (state.findingTier) params.set("risk_tier", state.findingTier);
    if (document.getElementById("findings-show-archived")?.checked) {
      params.set("include_archived", "true");
    }

    const rows = await apiJson(`/api/v1/findings?${params.toString()}`);
    state.findings = rows;

    const tbody = document.getElementById("findings-table-body");
    if (!rows.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="kpi-sub">No findings match the active tab/search filter.</td></tr>`;
      return;
    }
    tbody.innerHTML = rows
      .map(
        (f) => `<tr class="${f.is_archived ? "row-archived" : ""}">
          <td><span class="badge badge-${escapeHtml(f.risk_tier)}">${escapeHtml(f.risk_tier)}</span> <strong class="tabular">${f.composite_risk_score.toFixed(1)}</strong></td>
          <td class="mono"><strong>${escapeHtml(f.cve_id)}</strong> ${f.is_kev ? `<span class="badge badge-KEV">KEV</span>` : ""} ${f.is_archived ? `<span class="badge badge-ARCHIVED">ARCHIVED</span>` : ""}</td>
          <td class="mono">${escapeHtml(f.ip_address)}:${f.port}/${escapeHtml(f.protocol)}</td>
          <td>${escapeHtml(f.service_name || "-")}</td>
          <td>${(f.sources || []).map((s) => `<span class="badge badge-SRC">${escapeHtml(s)}</span>`).join("")}</td>
          <td><span class="badge badge-${escapeHtml(f.lifecycle_status)}">${escapeHtml(f.lifecycle_status)}</span></td>
          <td>
            <div class="action-cell">
              <button type="button" class="btn btn-sm" onclick="inspectFinding(${f.id})">Details</button>
              <button type="button" class="kebab-btn" aria-label="More finding actions" aria-expanded="false" onclick="toggleRowMenu(event, 'finding', ${f.id})">${KEBAB_ICON_SVG}</button>
            </div>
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

async function toggleArchiveItem(kind, id, displayName, currentlyArchived) {
  const endpointMap = { scan: "scans", asset: "assets", finding: "findings" };
  const resource = endpointMap[kind];
  if (!resource) return;
  const action = currentlyArchived ? "unarchive" : "archive";
  try {
    await apiJson(`/api/v1/${resource}/${id}/${action}`, { method: "POST" });
    showToast(`${currentlyArchived ? "Restored" : "Archived"} ${displayName}.`);
    await Promise.all([loadScans(), loadOverview(), loadAssets(), loadFindings()]);
  } catch (err) {
    showToast(err.message, true);
  }
}

async function stopScan(scanId, rowBtn = null) {
  if (!scanId) {
    showToast("No active scan ID found to stop.", true);
    return;
  }
  const stopBtn = document.getElementById("stop-active-scan-btn");
  if (stopBtn && String(state.activeScanId) === String(scanId)) {
    stopBtn.disabled = true;
    stopBtn.textContent = "Stopping...";
  }
  if (rowBtn) {
    rowBtn.disabled = true;
    rowBtn.textContent = "Stopping...";
  }
  if (state.pollTimer) {
    clearTimeout(state.pollTimer);
    state.pollTimer = null;
  }
  state.scansPollSeq += 1;
  try {
    await apiJson(`/api/v1/scans/${scanId}/stop`, { method: "POST" });
    state.hadActiveScans = false;
    state.activeScanId = null;
    showToast(`Stopped Scan #${scanId}. You can Resume anytime from History & Deltas.`);
    await Promise.all([loadScans(), loadOverview()]);
  } catch (err) {
    if (stopBtn) {
      stopBtn.disabled = false;
      stopBtn.textContent = "Stop Scan";
    }
    if (rowBtn) {
      rowBtn.disabled = false;
      rowBtn.textContent = "Stop";
    }
    showToast(`Stop failed: ${err.message}`, true);
  }
}

async function resumeScan(scanId) {
  try {
    await apiJson(`/api/v1/scans/${scanId}/resume`, { method: "POST" });
    state.hadActiveScans = true;
    showToast(`Resuming Scan #${scanId} from saved checkpoint.`);
    await loadScans();
  } catch (err) {
    showToast(`Resume failed: ${err.message}`, true);
  }
}

async function deleteItemByKind(kind, id, displayName) {
  const promptMap = {
    scan: `Permanently delete ${displayName} and its report data?`,
    asset: `Permanently delete asset ${displayName} and its attack-surface findings?`,
    finding: `Permanently delete finding ${displayName}?`,
  };
  const endpointMap = { scan: "scans", asset: "assets", finding: "findings" };
  if (!confirm(promptMap[kind] || `Delete ${displayName}?`)) return;
  try {
    await apiJson(`/api/v1/${endpointMap[kind]}/${id}`, { method: "DELETE" });
    showToast(`Deleted ${displayName}.`);
    await Promise.all([loadScans(), loadOverview(), loadAssets(), loadFindings()]);
  } catch (err) {
    showToast(err.message, true);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  document.addEventListener("click", (e) => {
    const pop = document.getElementById("action-popover");
    if (pop && pop.classList.contains("open") && !pop.contains(e.target) && !e.target.closest(".kebab-btn")) {
      closeActionPopover();
    }
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      closeActionPopover();
      closeModal();
    }
  });
  window.addEventListener("resize", closeActionPopover);
  window.addEventListener("scroll", closeActionPopover, true);

  document.querySelectorAll("[data-view]").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });

  document.getElementById("overview-scan-select")?.addEventListener("change", (e) => {
    state.overviewScanId = e.target.value;
    loadOverview();
  });

  document.querySelectorAll("[data-kpi-action]").forEach((card) => {
    const activate = () => {
      const action = card.dataset.kpiAction;
      if (action === "hosts" || action === "ports") {
        switchView("assets");
      } else if (action === "findings") {
        state.findingTab = "ALL";
        state.findingTier = null;
        syncFindingTabsUi();
        switchView("findings");
      } else if (action === "remediated") {
        state.findingTab = "REMEDIATED";
        state.findingTier = null;
        syncFindingTabsUi();
        switchView("findings");
      }
    };
    card.addEventListener("click", activate);
    card.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        activate();
      }
    });
  });

  document.querySelectorAll("[data-funnel-action]").forEach((col) => {
    const activate = () => {
      const action = col.dataset.funnelAction;
      if (action === "raw") {
        switchView("assets");
      } else if (action === "dedup") {
        state.findingTab = "ALL";
        state.findingTier = null;
        syncFindingTabsUi();
        switchView("findings");
      } else if (action === "crit") {
        const critCount = state.dashboard?.breakdowns?.by_severity?.CRITICAL || 0;
        const kevCount = state.dashboard?.kpis?.kev_count || 0;
        if (critCount === 0 && kevCount > 0) {
          state.findingTab = "KEV";
          state.findingTier = null;
        } else {
          state.findingTab = "ALL";
          state.findingTier = "CRITICAL";
        }
        syncFindingTabsUi();
        switchView("findings");
      }
    };
    col.addEventListener("click", activate);
    col.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        activate();
      }
    });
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
      syncFindingTabsUi();
      loadFindings();
    });
  });

  document.getElementById("finding-tier-chip")?.addEventListener("click", () => {
    state.findingTier = null;
    syncFindingTabsUi();
    loadFindings();
  });

  document.getElementById("history-show-archived")?.addEventListener("change", loadScans);
  document.getElementById("reports-show-archived")?.addEventListener("change", loadScans);
  document.getElementById("assets-show-archived")?.addEventListener("change", loadAssets);
  document.getElementById("findings-show-archived")?.addEventListener("change", loadFindings);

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
  document.getElementById("stop-active-scan-btn")?.addEventListener("click", (e) => {
    const fallbackActive = state.scans.find(
      (s) => s.status === "pending" || s.status === "running"
    );
    const scanId = Number(
      e.currentTarget.dataset.scanId || state.activeScanId || (fallbackActive ? fallbackActive.id : 0)
    );
    if (scanId) {
      stopScan(scanId);
    } else {
      showToast("No active scan found to stop.", true);
      loadScans();
    }
  });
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
