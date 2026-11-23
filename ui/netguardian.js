/**
 * NetGuardian Real-Time Controller
 * Polls native Python bridge every second for live hardware telemetry,
 * real relay-hop latencies, Wi-Fi link parameters, and connected devices.
 */

let activeHogApp = null;
let pollTimer = null;
let isInitialized = false;

function safeInit() {
  if (isInitialized) return;
  if (window.pywebview && window.pywebview.api) {
    isInitialized = true;
    initNetGuardian();
  }
}

// 1. Direct check in case pywebview is already ready
if (window.pywebview && window.pywebview.api) {
  safeInit();
}

// 2. PyWebView ready event
window.addEventListener("pywebviewready", () => {
  safeInit();
});

// 3. Fallback initialization on DOMContentLoaded
document.addEventListener("DOMContentLoaded", () => {
  setupEventListeners();
  safeInit();
});

// 4. Fallback polling for pywebview bridge
const initPoller = setInterval(() => {
  if (isInitialized) {
    clearInterval(initPoller);
  } else if (window.pywebview && window.pywebview.api) {
    clearInterval(initPoller);
    safeInit();
  }
}, 150);
setTimeout(() => clearInterval(initPoller), 5000);

function initNetGuardian() {
  setupEventListeners();
  loadInitialDevices();
  startRealtimeLoop();
  checkRouterStatus();
  // Auto-refresh devices after 4 seconds (once background ARP sweep fills cache), and every 20 seconds
  setTimeout(() => loadInitialDevices(false), 4000);
  setInterval(() => loadInitialDevices(false), 20000);

  // Sprint 7: reflecting real router-login state on the header button
  refreshRouterLoginButtonState();
  setTimeout(() => refreshOptimizeState(), 1500);

  // Sprint 6: router DHCP naming status (where phone names come from)
  refreshDhcpNameStatus();
  setTimeout(() => refreshDhcpNameStatus(), 6000);   // DHCP fetch is async
  setInterval(() => refreshDhcpNameStatus(), 10000);

  // Sprint 10a: offer the one-time speed-unit check when it is actually needed
  refreshSpeedCheckStatus();
  setTimeout(() => refreshSpeedCheckStatus(), 8000);

  // One-click updates: check at start and every 6 hours (quiet when offline)
  loadVersionLabel();
  setTimeout(() => checkForUpdates(), 3000);
  setInterval(() => checkForUpdates(), 6 * 60 * 60 * 1000);

  // Sprint 5: 24h sparkline + overnight health check
  refreshSparkline();
  setTimeout(() => refreshSparkline(), 5000);   // catch the first recorded sample
  setInterval(() => refreshSparkline(), 60000);
}

// ---------------------------------------------------------------------------
// One-click updates. Nothing installs until the user clicks the green button.
// ---------------------------------------------------------------------------
async function loadVersionLabel() {
  try {
    const v = await window.pywebview.api.get_version();
    const el = document.getElementById("app-version-label");
    if (el && v) el.textContent = "v" + v;
  } catch (e) {}
}

function showUpdateState(r) {
  const btn = document.getElementById("btn-update-now");
  const txt = document.getElementById("update-status-text");
  if (!btn || !txt) return;
  btn.classList.add("hidden");
  txt.classList.add("hidden");
  if (!r || r.state !== "available") return;   // offline / no release / up to date: stay quiet
  if (r.can_install) {
    btn.textContent = "⬆ Update available (v" + r.latest + ") - click to install";
    btn.disabled = false;
    btn.classList.remove("hidden");
  } else {
    txt.textContent = "Update available (v" + r.latest + ") - install it from the app, not from source";
    txt.classList.remove("hidden");
  }
}

async function checkForUpdates() {
  if (!window.pywebview?.api?.check_for_updates) return;
  try {
    showUpdateState(await window.pywebview.api.check_for_updates());
  } catch (e) {}
}

async function installUpdate() {
  const btn = document.getElementById("btn-update-now");
  const txt = document.getElementById("update-status-text");
  if (!btn || btn.disabled || !window.pywebview?.api?.apply_update) return;
  btn.disabled = true;
  btn.textContent = "Downloading and checking the update...";
  try {
    const r = await window.pywebview.api.apply_update();
    if (r && r.ok) {
      btn.textContent = "Restarting NetGuardian...";
      return;
    }
    btn.classList.add("hidden");
    if (txt) {
      txt.textContent = (r && r.message) || "The update could not be installed. Nothing was changed.";
      txt.classList.remove("hidden");
    }
    setTimeout(() => checkForUpdates(), 60000);
  } catch (e) {
    btn.disabled = false;
    btn.textContent = "Update failed - click to try again";
  }
}

async function checkRouterStatus() {
  if (!window.pywebview?.api) return;
  try {
    const r = await window.pywebview.api.get_router_status();
    const badge = document.getElementById("badge-router-status");
    if (r && badge && r.learned) {
      badge.innerHTML = `<span class="dot dot-green"></span> ROUTER: ${escapeHtml(r.model.toUpperCase())} (LINKED)`;
      badge.title = `${r.model} Learned & Linked. Click to open Console.`;
    }
  } catch (e) {}
}

function setupEventListeners() {
  // Speed Test Modal
  document.getElementById("btn-open-speedtest")?.addEventListener("click", () => openSpeedTestModal());

  // Launch Desktop Floating Pill
  document.getElementById("btn-launch-pill")?.addEventListener("click", () => launchFloatingPill());

  // Airtime Contention Warning Buttons
  document.getElementById("btn-pause-hog")?.addEventListener("click", () => handleTerminateHog());
  document.getElementById("btn-dismiss-warning")?.addEventListener("click", () => {
    document.getElementById("traffic-warning-box")?.classList.add("hidden");
  });

  // Action Buttons
  document.getElementById("btn-dns-bench")?.addEventListener("click", () => handleDnsBenchmark());
  document.getElementById("btn-flush-dns")?.addEventListener("click", () => handleFlushDns());
  document.getElementById("btn-open-router")?.addEventListener("click", () => handleOpenRouter());
  document.getElementById("btn-isp-report")?.addEventListener("click", () => handleExportIspReport());
  document.getElementById("btn-refresh-devices")?.addEventListener("click", () => loadInitialDevices(true));
}

function startRealtimeLoop() {
  if (pollTimer) clearInterval(pollTimer);
  pollRealtimeData();
  pollTimer = setInterval(pollRealtimeData, 1000);
}

async function pollRealtimeData() {
  if (!window.pywebview?.api) return;
  try {
    const data = await window.pywebview.api.get_realtime_data();
    updateBandwidthUI(data.bandwidth);
    updateRelayStagesUI(data.relay_stages);
    updateWifiUI(data.wifi);
    updateTrafficWarningUI(data.traffic_alert);
    updateHeroVerdictUI(data.relay_stages, data.bandwidth, data.wifi, data.verdict);
    if (data.top_apps) {
      window.__ngLastApps = data.top_apps;
      window.__ngAppsStatus = data.top_apps_status || null;
      // Readable list: redraw at most every 3 s, and never while the mouse is
      // over it (so the user can read a row and click its button).
      const list = document.getElementById("hogs-container");
      const hovering = list && list.matches(":hover");
      const nowMs = Date.now();
      if (!hovering && nowMs - (window.__ngAppsDrawnAt || 0) >= APPS_REDRAW_MS) {
        window.__ngAppsDrawnAt = nowMs;
        updateTopHogsUI(data.top_apps);
      }
    }
    maybeRecordHistory();
  } catch (err) {
    console.error("Poll telemetry error:", err);
  }
}

// Sprint 4: record one history rollup per minute. The backend also buckets by
// minute, so a double-call can never create duplicate rows.
let lastHistoryTick = 0;
function maybeRecordHistory() {
  const now = Date.now();
  if (now - lastHistoryTick < 60000) return;
  lastHistoryTick = now;
  try {
    window.pywebview?.api?.record_history_sample?.(window.__ngDeviceCount ?? null);
  } catch (e) {}
}

let lastPlanCheck = 0;

// Sprint 8a: the hero card now renders the backend verdict (core/verdict.py)
// instead of rebuilding the diagnosis in JS. The old version invented numbers
// when data was missing - `${h4 || 35}` printed a 35 ms ping that was never
// measured, and `|| "0.0 KB/s"` claimed zero traffic when the counter had
// simply not reported yet. Both are gone.

const VERDICT_ICONS = { good: "🟢", warn: "🟡", bad: "🔴", neutral: "⚪" };

// Kept as a fallback for the split second before the first verdict arrives.
function legacyStagesToText(stages) {
  const h1 = stages?.hop1?.ms;
  const h4 = stages?.hop4?.ms;
  if (h1 == null && h4 == null) {
    return { icon: "🔴", head: "Connection Disconnected", sub: "Cannot reach your router or the internet." };
  }
  return { icon: "⚪", head: "Measuring your connection…", sub: "First readings arrive in a few seconds." };
}

function renderVerdict(verdict, stages) {
  const iconEl = document.getElementById("hero-status-icon");
  const headEl = document.getElementById("hero-headline");
  const subEl = document.getElementById("hero-subline");
  const confEl = document.getElementById("verdict-confidence");
  const remedyEl = document.getElementById("btn-verdict-remedy");
  if (!iconEl || !headEl || !subEl) return;

  if (!verdict || !verdict.headline) {
    const fb = legacyStagesToText(stages);
    iconEl.innerText = fb.icon;
    headEl.innerText = fb.head;
    subEl.innerText = fb.sub;
    if (confEl) { confEl.className = "verdict-confidence low"; confEl.innerText = "Measuring"; }
    if (remedyEl) remedyEl.classList.add("hidden");
    return;
  }

  iconEl.innerText = VERDICT_ICONS[verdict.tone] || "⚪";
  headEl.innerText = verdict.headline;
  subEl.innerText = verdict.detail || "";

  if (confEl) {
    const conf = verdict.confidence || "low";
    confEl.className = `verdict-confidence ${conf}`;
    confEl.innerText = conf === "high" ? "High confidence"
                     : conf === "medium" ? "Likely" : "Low confidence";
    confEl.title = conf === "high"
      ? "Several independent measurements agree."
      : conf === "medium"
        ? "Based on one solid measurement — the wording reflects that."
        : "Only a weak signal was available, so this is deliberately vague.";
  }

  if (remedyEl) {
    if (verdict.remedy && verdict.remedy.label) {
      remedyEl.classList.remove("hidden");
      remedyEl.innerText = verdict.remedy.label;
      remedyEl.dataset.kind = verdict.remedy.kind || "";
    } else {
      remedyEl.classList.add("hidden");
      remedyEl.dataset.kind = "";
    }
  }

  renderVerdictEvidence(verdict.evidence);
}

// The evidence grid is only rebuilt when its content actually changes, so
// expanding it does not flicker on the once-per-second poll.
let lastEvidenceSignature = "";
function renderVerdictEvidence(evidence) {
  const grid = document.getElementById("verdict-evidence-grid");
  if (!grid || !Array.isArray(evidence)) return;

  const signature = evidence.map((e) => `${e.label}=${e.value}`).join("|");
  if (signature === lastEvidenceSignature) return;
  lastEvidenceSignature = signature;

  grid.innerHTML = "";
  evidence.forEach((item) => {
    const box = document.createElement("div");
    box.className = "verdict-evidence-item";
    const isUnknown = /^(unknown|unavailable)$/i.test(String(item.value || ""));
    box.innerHTML =
      `<span class="ev-label">${escapeHtml(item.label)}</span>` +
      `<span class="ev-value${isUnknown ? " unknown" : ""}">${escapeHtml(item.value)}</span>`;
    grid.appendChild(box);
  });
}

window.toggleVerdictEvidence = function() {
  const card = document.getElementById("verdict-evidence-card");
  const btn = document.getElementById("btn-verdict-evidence");
  if (!card) return;
  const nowOpen = card.classList.toggle("hidden") === false;
  if (btn) {
    btn.setAttribute("aria-expanded", nowOpen ? "true" : "false");
    btn.innerText = nowOpen ? "Hide" : "Why?";
  }
};

// Every remedy must lead somewhere real, or it should not be shown at all.
window.handleVerdictRemedy = function() {
  const btn = document.getElementById("btn-verdict-remedy");
  const kind = btn?.dataset.kind || "";

  if (kind === "isp_report") {
    handleExportIspReport();
  } else if (kind === "wifi_tips") {
    showFeedback("📶 Try in this order: 1) switch to the 5 GHz network if your router " +
                 "broadcasts one, 2) move closer to the router, 3) pause big downloads " +
                 "on other devices. NetGuardian re-measures automatically.");
  } else if (kind === "apps") {
    const card = document.querySelector(".hogs-card");
    card?.scrollIntoView({ behavior: "smooth", block: "center" });
    showFeedback("🔥 Stop the busiest app below and watch the delay drop.");
  }
};

async function updateHeroVerdictUI(stages, bw, wifi, verdict) {
  renderVerdict(verdict, stages);

  const now = Date.now();
  if (now - lastPlanCheck > 4000) {
    lastPlanCheck = now;
    updatePlanDiagnosticUI();
  }
}

async function updatePlanDiagnosticUI() {
  if (!window.pywebview?.api) return;
  try {
    const diag = await window.pywebview.api.get_plan_diagnostic();
    if (!diag) return;
    const btnPlan = document.getElementById("btn-edit-plan");
    const descPlan = document.getElementById("hero-plan-desc");
    if (btnPlan) btnPlan.innerText = `${diag.plan_mbps} Mbps Plan ✏️`;
    if (descPlan) {
      descPlan.innerText = diag.verdict || "Headroom calculated.";
      // Colour-code the plan verdict so a borderline link is visibly amber, not green
      const tone = diag.bottleneck === "WIFI" || diag.bottleneck === "DISCONNECTED"
        ? "text-red"
        : diag.bottleneck === "BORDERLINE" || diag.bottleneck === "UNKNOWN"
          ? "text-amber"
          : "text-green";
      descPlan.className = `plan-bar-desc ${tone}`;
    }
  } catch (e) {}
}

function updateBandwidthUI(bw) {
  if (!bw) return;
  // Sprint 8a: "—" when the counter has not reported, never a fake 0.0 KB/s.
  const dl = bw.download_formatted || "—";
  const ul = bw.upload_formatted || "—";
  const dlEl = document.getElementById("live-dl-text");
  const ulEl = document.getElementById("live-ul-text");
  if (dlEl) dlEl.innerText = dl;
  if (ulEl) ulEl.innerText = ul;
  const heroDl = document.getElementById("hero-live-dl");
  const heroUl = document.getElementById("hero-live-ul");
  if (heroDl) heroDl.innerText = dl;
  if (heroUl) heroUl.innerText = ul;
}

function updateRelayStagesUI(stages) {
  if (!stages) return;

  // Hop 1: Laptop to Router Gateway
  const h1 = stages.hop1;
  const h1MsEl = document.getElementById("hop1-ms");
  const h1DotEl = document.getElementById("hop1-dot");
  const h1Box = document.getElementById("hop1-box");
  const h1Target = document.getElementById("hop1-target");

  // Show which method confirmed the gateway (Issue 4: hotspots refuse TCP probes)
  const methodNote = h1.method === "arp" ? " (ARP)" : h1.method === "route" ? " (via route)" : "";
  if (h1Target) h1Target.innerText = (h1.target || "Gateway") + methodNote;

  if (h1.ms !== null) {
    h1MsEl.innerText = `${h1.ms} ms`;
    applyHopHealth(h1.ms, 25, 60, h1MsEl, h1DotEl, h1Box);
  } else {
    h1MsEl.innerText = "Offline";
    setHopError(h1MsEl, h1DotEl, h1Box);
  }

  // Hop 2: Router to Bridge / Uplink
  const h2 = stages.hop2;
  const h2MsEl = document.getElementById("hop2-ms");
  const h2DotEl = document.getElementById("hop2-dot");
  const h2Box = document.getElementById("hop2-box");
  const h2TargetEl = document.getElementById("hop2-target");
  if (h2TargetEl) {
    h2TargetEl.innerText = h2.target || "Direct Link";
  }
  if (h2.status === "bypassed" || h2.ms === null) {
    h2MsEl.innerText = "Bypassed";
    h2MsEl.className = "hop-ms text-blue";
    h2DotEl.className = "dot dot-blue";
    h2Box.className = "hop-box";
  } else {
    h2MsEl.innerText = `${h2.ms} ms`;
    applyHopHealth(h2.ms, 20, 50, h2MsEl, h2DotEl, h2Box);
  }

  // Hop 3: Regional ISP Fiber Hub
  const h3 = stages.hop3;
  const h3MsEl = document.getElementById("hop3-ms");
  const h3DotEl = document.getElementById("hop3-dot");
  const h3Box = document.getElementById("hop3-box");
  const h3TargetEl = document.getElementById("hop3-target");
  if (h3TargetEl && h3.target) {
    h3TargetEl.innerText = h3.source === "isp_dns"
      ? `Your ISP DNS (${h3.target})`
      : `Nearest Peering (${h3.target})`;
  }
  if (h3.ms !== null) {
    h3MsEl.innerText = `${h3.ms} ms`;
    applyHopHealth(h3.ms, 50, 120, h3MsEl, h3DotEl, h3Box);
  } else {
    h3MsEl.innerText = "-- ms";
  }

  // Hop 4: Global Internet DNS
  const h4 = stages.hop4;
  const h4MsEl = document.getElementById("hop4-ms");
  const h4DotEl = document.getElementById("hop4-dot");
  const h4Box = document.getElementById("hop4-box");
  if (h4.ms !== null) {
    h4MsEl.innerText = `${h4.ms} ms`;
    applyHopHealth(h4.ms, 80, 160, h4MsEl, h4DotEl, h4Box);
  } else {
    h4MsEl.innerText = "Timeout";
    setHopError(h4MsEl, h4DotEl, h4Box);
  }

  // Diagnosis Bar & Overall Badge
  const diagBox = document.getElementById("diagnosis-box");
  const diagText = document.getElementById("diagnosis-text");
  const diagIcon = document.getElementById("diagnosis-icon");
  const overallBadge = document.getElementById("overall-relay-badge");

  diagText.innerText = stages.diagnosis || "All stages clean.";
  if (stages.overall_status === "healthy") {
    diagBox.className = "diagnosis-bar diagnosis-green";
    diagIcon.innerText = "🟢";
    overallBadge.className = "badge badge-green";
    overallBadge.innerText = stages.total_rtt_ms ? `Ping: ${Math.round(stages.total_rtt_ms)} ms` : "Fast";
  } else if (stages.overall_status === "warning") {
    diagBox.className = "diagnosis-bar diagnosis-amber";
    diagIcon.innerText = "🟡";
    overallBadge.className = "badge badge-amber";
    overallBadge.innerText = "Lag Detected";
  } else {
    diagBox.className = "diagnosis-bar diagnosis-red";
    diagIcon.innerText = "🔴";
    overallBadge.className = "badge badge-red";
    overallBadge.innerText = "Disconnected";
  }
}

function applyHopHealth(ms, goodThreshold, warnThreshold, textEl, dotEl, boxEl) {
  if (ms <= goodThreshold) {
    textEl.className = "hop-ms text-green";
    dotEl.className = "dot dot-green";
    boxEl.className = "hop-box";
  } else if (ms <= warnThreshold) {
    textEl.className = "hop-ms text-amber";
    dotEl.className = "dot dot-amber";
    boxEl.className = "hop-box hop-lag";
  } else {
    textEl.className = "hop-ms text-red";
    dotEl.className = "dot dot-red";
    boxEl.className = "hop-box hop-error";
  }
}

function setHopError(textEl, dotEl, boxEl) {
  textEl.className = "hop-ms text-red";
  dotEl.className = "dot dot-red";
  boxEl.className = "hop-box hop-error";
}

function updateWifiUI(wifi) {
  if (!wifi) return;

  const ssidBadge = document.getElementById("wifi-ssid-badge");
  const sigText = document.getElementById("wifi-signal-text");
  const sigBar = document.getElementById("wifi-signal-bar");
  const phyText = document.getElementById("wifi-phy-text");
  const rxText = document.getElementById("wifi-rx-rate");
  const txText = document.getElementById("wifi-tx-rate");
  const bssidText = document.getElementById("wifi-bssid-text");
  const ceilingVal = document.getElementById("wifi-ceiling-val");

  if (wifi.connected) {
    ssidBadge.innerText = wifi.ssid || "Connected";
    sigText.innerText = `${wifi.signal_percent}% (${wifi.signal_health || "Active"})`;
    sigBar.style.width = `${wifi.signal_percent}%`;
    sigBar.className = wifi.signal_percent > 65 ? "progress-fill fill-green" : (wifi.signal_percent > 40 ? "progress-fill fill-amber" : "progress-fill fill-red");

    phyText.innerText = wifi.phy_type || "802.11";
    rxText.innerText = `${wifi.rx_mbps} Mbps`;
    txText.innerText = `${wifi.tx_mbps} Mbps`;
    bssidText.innerText = wifi.bssid || "Auto";
    ceilingVal.innerHTML = `<span class="text-green font-bold">${wifi.calculated_ceiling_mbps || 0} Mbps</span> <span style="font-size: 11px; color: #94a3b8; font-weight: normal;">(${wifi.calculated_ceiling_mbytes || "0 MB/s"})</span>`;
    // Issue 5: show the arithmetic so the ceiling is never a mystery number
    const ceilingSubEl = document.getElementById("wifi-ceiling-sub");
    if (ceilingSubEl) {
      if (wifi.link_rate_mbps && wifi.overhead_percent) {
        ceilingSubEl.innerText = `Raw ${wifi.phy_type || "Wi-Fi"} link is ${wifi.link_rate_mbps} Mbps. After ${wifi.overhead_percent}% radio & protocol overhead (headers, ACKs, half-duplex), about ${wifi.calculated_ceiling_mbps} Mbps of real download traffic is possible.`;
      } else {
        ceilingSubEl.innerText = "Estimated maximum download limit based on current Wi-Fi link rate and airtime.";
      }
    }
  } else {
    ssidBadge.innerText = "Disconnected";
    sigText.innerText = "No Wi-Fi";
    sigBar.style.width = "0%";
    phyText.innerText = "--";
    rxText.innerText = "-- Mbps";
    txText.innerText = "-- Mbps";
    bssidText.innerText = "--";
    ceilingVal.innerText = "--";
  }
}

function updateTrafficWarningUI(alertData) {
  const box = document.getElementById("traffic-warning-box");
  const title = document.getElementById("warning-title");
  const msg = document.getElementById("warning-msg");
  const btnPause = document.getElementById("btn-pause-hog");

  if (alertData && alertData.alert) {
    activeHogApp = alertData.app_name;
    box.classList.remove("hidden");
    title.innerText = `${alertData.app_name} is using a lot of internet`;
    msg.innerText = alertData.message;
    btnPause.innerText = `🛑 Stop ${alertData.app_name}`;
    btnPause.classList.toggle("hidden", alertData.can_stop === false);
  } else {
    activeHogApp = null;
    box.classList.add("hidden");
  }
}

// Progressive UI mode. Declared here (not further down) because the apps
// renderer below reads it on every poll.
let isAdvancedMode = false;

// Sprint 7: Simple Mode shows the 3 biggest consumers; Advanced shows them all.
// The backend already sorts by real bandwidth, so slicing is honest.
const SIMPLE_MODE_APP_LIMIT = 3;
const APPS_REDRAW_MS = 3000;

function selectAppsForMode(apps, advanced) {
  if (!apps) return [];
  return advanced ? apps : apps.slice(0, SIMPLE_MODE_APP_LIMIT);
}

function updateTopHogsUI(apps) {
  const container = document.getElementById("hogs-container");
  const countBadge = document.getElementById("hogs-count-badge");
  if (!container) return;

  const total = apps ? apps.length : 0;
  const visible = selectAppsForMode(apps, isAdvancedMode);

  if (total === 0) {
    // Never show guessed numbers: say exactly why the list is empty.
    const st = window.__ngAppsStatus || {};
    let msg = "No app is using the internet right now.";
    if (st.state === "needs_admin") {
      msg = "To see which apps use your internet, close NetGuardian and open it again, " +
            "then click Yes when Windows asks for permission.";
    } else if (st.state === "error") {
      msg = `Could not read app internet use from Windows. ${st.message || ""}`;
    }
    container.innerHTML = `<div class="loading-state">${escapeHtml(msg)}</div>`;
    if (countBadge) countBadge.innerText = (st.state === "running" || !st.state) ? "0 Active" : "Unavailable";
    return;
  }

  if (countBadge) {
    countBadge.innerText = isAdvancedMode
      ? `${total} Monitored`
      : `Top ${visible.length} of ${total}`;
  }
  container.innerHTML = "";
  container.classList.toggle("simple-mode", !isAdvancedMode);

  visible.forEach(app => {
    const row = document.createElement("div");
    row.className = "hog-row";

    const pid = app.pid || (app.pids && app.pids[0]) || 0;
    const name = escapeHtml(app.name || "App");

    let statusPill = "";
    if (app.is_paused) {
      statusPill = `<span class="device-tag tag-unknown" style="font-size: 10px;">⏸️ Internet paused</span>`;
    } else if (app.download_bps > 20480 || app.upload_bps > 20480) {
      statusPill = `<span class="device-tag tag-blocked" style="font-size: 10px;">🔥 Active Bandwidth</span>`;
    } else {
      statusPill = `<span class="device-status-badge status-online" style="font-size: 10px;">🟢 Normal</span>`;
    }

    row.innerHTML = `
      <div class="hog-left">
        <span class="hog-icon">${app.icon || "📦"}</span>
        <div class="hog-info">
          <strong class="hog-name">${name}</strong>
          <span class="hog-meta">⬇️ ${escapeHtml(app.download_formatted)} • ⬆️ ${escapeHtml(app.upload_formatted)}</span>
        </div>
      </div>
      <div class="hog-actions">
        ${statusPill}
        ${app.is_paused
          ? `<button class="btn-resume-app" onclick="resumeApp('${name}')" title="Turn ${name}'s internet back on">▶️ Resume</button>`
          : (app.can_stop === false ? "" :
             `<button class="btn-pause-app" onclick="pauseApp('${name}')" title="Switch off ${name}'s internet. The app stays open.">⏸️ Pause</button>`)}
        ${app.can_stop === false || app.is_paused ? "" :
          `<button class="btn-stop-app" onclick="stopApp('${pid}', '${name}')" title="Close ${name} completely">🛑 Stop App</button>`}
      </div>
    `;
    container.appendChild(row);
  });

  // Sprint 7: tell the user explicitly when rows are being held back
  if (!isAdvancedMode && total > visible.length) {
    const note = document.createElement("div");
    note.className = "hogs-simple-note";
    note.innerText = `Showing the ${visible.length} busiest apps. ` +
                     `Turn on ⚙️ Advanced to see all ${total}.`;
    container.appendChild(note);
  }
}

async function loadInitialDevices(sweepNow = false) {
  const container = document.getElementById("devices-container");
  const badge = document.getElementById("devices-count-badge");
  const scanBtn = document.getElementById("btn-refresh-devices");
  if (!container || !window.pywebview?.api) return;

  if (sweepNow && scanBtn) {
    scanBtn.innerText = "⏳ Sweeping...";
    scanBtn.disabled = true;
    badge.innerText = "Sweeping Subnet...";
  }

  try {
    const devices = await window.pywebview.api.scan_devices(sweepNow);
    const onlineDevices = devices.filter(d => d.is_online !== false);
    badge.innerText = `${onlineDevices.length} Online`;
    // Expose the live count to history sampling without another IPC call
    window.__ngDeviceCount = onlineDevices.length;
    container.innerHTML = "";

    if (devices.length === 0) {
      container.innerHTML = `<div class="loading-state">No devices discovered on subnet.</div>`;
      return;
    }

    devices.forEach(d => {
      const row = document.createElement("div");
      row.className = "device-row";

      let icon = "📱";
      let tagClass = "tag-device";
      let tagText = "Device";

      if (d.is_self) {
        icon = "💻";
        tagClass = "tag-self";
        tagText = "This PC";
      } else if (d.is_gateway) {
        icon = "🌐";
        tagClass = "tag-gateway";
        tagText = "Main Gateway";
      } else if (d.is_tagged) {
        icon = d.type === "router" ? "📡" : "📱";
        tagClass = "tag-family";
        tagText = "🟢 Family Device";
      } else {
        icon = "📱";
        tagClass = "tag-unknown";
        tagText = "🟡 Untagged / New";
      }

      // Router Origin Badge (Dynamic: Hotspot, Sub-Router, or Gateway)
      let originTag = "";
      if (d.router_origin) {
        let tagClass = "tag-mainrouter";
        const originLower = d.router_origin.toLowerCase();
        if (originLower.includes("hotspot")) {
          tagClass = "tag-subrouter";
        } else if (originLower.includes("tenda") || originLower.includes("sub") || originLower.includes("bridge")) {
          tagClass = "tag-subrouter";
        }
        originTag = `<span class="device-tag ${tagClass}">${escapeHtml(d.router_origin)}</span>`;
      }

      const statusTag = d.uptime
        ? `<span class="device-status-badge status-online">🟢 ${escapeHtml(d.uptime)}</span>`
        : (d.is_online !== false
            ? `<span class="device-status-badge status-online">🟢 Active</span>`
            : `<span class="device-status-badge status-linked">📡 Linked</span>`);

      const showTagBtn = !d.is_self;

      row.innerHTML = `
        <div class="device-left">
          <span class="device-icon">${icon}</span>
          <div>
            <strong class="device-name">${escapeHtml(d.name || "Connected Device")}</strong>
            <span class="device-sub">${escapeHtml(d.model || "")}</span>
            <span class="device-sub-meta">${escapeHtml(d.ip)} • ${escapeHtml(d.mac)}${renderDiscoveryBadge(d)}</span>
            ${renderLiveRate(d)}
            ${renderRatePending(d)}
            ${renderDeviceLink(d)}
          </div>
        </div>
        <div class="device-right-actions">
          ${originTag}
          <span class="device-tag ${tagClass}">${tagText}</span>
          ${statusTag}
          ${d.is_blocked ? `<span class="device-tag tag-blocked" style="background: rgba(239, 68, 68, 0.2); color: #f87171; border: 1px solid rgba(239,68,68,0.4);">BLOCKED</span>` : ""}
          ${showTagBtn ? `<button class="btn-tag-device" onclick="openTagModal('${escapeHtml(d.ip)}', '${escapeHtml(d.name || "")}', '${escapeHtml(d.model || "")}', '${escapeHtml(d.mac || "")}')">${d.is_tagged ? "✏️ Tag Model" : "🏷️ Tag Family"}</button>` : ""}
          ${(!d.is_self && !d.is_gateway && d.mac && d.mac !== "--") ? 
            (d.is_blocked ? 
              `<button class="btn-tag-device" onclick="unblockDevice('${escapeHtml(d.mac)}')" style="color: #10b981; border-color: rgba(16, 185, 129, 0.4);" title="Unblock this device">♻️ Unblock</button>` :
              `<button class="btn-kick-device" onclick="openBlockModal('${escapeHtml(d.ip)}', '${escapeHtml(d.mac)}', '${escapeHtml(d.name || "Device")}')" title="Block this device from your Wi-Fi">🚫 Block</button>`)
            : ""}
        </div>
      `;
      container.appendChild(row);
    });
  } catch (err) {
    console.error("Error loading devices:", err);
  } finally {
    if (scanBtn) {
      scanBtn.innerText = "Scan Now";
      scanBtn.disabled = false;
    }
  }
}

// --- Sprint 6: tell the user where phone names come from ---

// Phones use randomised Wi-Fi MACs and ignore multicast, so the router's DHCP
// table is the only place their real name can be read. This renders an honest
// status line instead of silently showing "Smartphone" forever.
function renderDhcpNameStatus(info) {
  const box = document.getElementById("dhcp-name-status");
  if (!box) return;
  if (!info) { box.className = "dhcp-status hidden"; return; }

  const state = info.state || "idle";
  const named = info.named || 0;
  const count = info.count || 0;

  if (state === "ok" && count > 0) {
    box.className = "dhcp-status ok";
    box.innerText = `📋 Router named ${named} of ${count} device(s) from its DHCP table.`;
  } else if (state === "ok") {
    box.className = "dhcp-status warn";
    box.innerText = "📋 Router reachable but its DHCP table was empty.";
  } else if (state === "fetching") {
    box.className = "dhcp-status";
    box.innerText = "⏳ Reading device names from your router…";
  } else if (state === "idle" || info.error === "no_credentials") {
    box.className = "dhcp-status warn";
    box.innerText = "💡 Add your router login in Settings so phones show their real " +
                    "names (e.g. realme-GT-6) instead of \"Smartphone\".";
  } else {
    box.className = "dhcp-status warn";
    box.innerText = `⚠️ Could not read the router's device list (${info.error || "unknown"}). ` +
                    "Names fall back to hardware lookup.";
  }
}

async function refreshDhcpNameStatus() {
  if (!window.pywebview?.api?.get_dhcp_client_names) return;
  try {
    renderDhcpNameStatus(await window.pywebview.api.get_dhcp_client_names(false));
  } catch (e) {
    renderDhcpNameStatus({ state: "error", error: "bridge error" });
  }
}

// --- Sprint 3: discovery badge + honest live per-device rate ---

// Small pill showing HOW the name was learned, so the user trusts it.
function renderDiscoveryBadge(d) {
  if (!d.discovery_source) return "";
  const labels = {
    "UPnP/SSDP": "UPnP",
    "mDNS/Bonjour": "mDNS",
    "NetBIOS": "NetBIOS",
    // Sprint 6: the router's DHCP lease table named this device
    "router_dhcp": "Router",
  };
  const label = labels[d.discovery_source] || d.discovery_source;
  const svc = d.discovered_service ? ` · ${d.discovered_service}` : "";
  // Sprint 6: be explicit about why a router-sourced name is trustworthy
  const title = d.named_by_router
    ? "Name read from your router's DHCP lease table"
    : `Name detected via ${d.discovery_source}`;
  const icon = d.named_by_router ? "📋" : "🔎";
  return ` <span class="device-tag tag-discovery" title="${escapeHtml(title)}">${icon} ${escapeHtml(label)}${escapeHtml(svc)}</span>`;
}

// Renders ↓/↑ only when a number is genuinely measured. Never invents 0 KB/s.
function renderLiveRate(d) {
  const r = d.live_rate || {};
  const hasDl = r.dl_bps !== null && r.dl_bps !== undefined && r.dl_bps > 0;
  const hasUl = r.ul_bps !== null && r.ul_bps !== undefined && r.ul_bps > 0;

  if (hasDl || hasUl) {
    const kind = r.confidence === "measured" ? "measured" : "estimated";
    return `<span class="device-rate" title="${kind} live throughput">
      <span class="rate-dl">↓ ${escapeHtml(r.dl_formatted || "0 B/s")}</span>
      <span class="rate-ul">↑ ${escapeHtml(r.ul_formatted || "0 B/s")}</span>
    </span>`;
  }

  if (r.confidence === "unavailable") {
    return `<span class="device-rate device-rate-idle" title="Per-device traffic cannot be seen from this PC without router login">↓ — &nbsp; ↑ —</span>`;
  }
  return "";
}

// Sprint 10a: this router DOES measure per-device traffic, but its unit is
// undocumented. Until the one-time check proves the unit, the honest answer is
// "we can see it but cannot state it yet" - never a number we have not measured.
function renderRatePending(d) {
  if (!d.rate_unit_pending) return "";
  return `<span class="device-rate device-rate-pending" title="Your router reports this device's live speed, but the unit is not confirmed yet. Run the one-time speed check so the number can be shown accurately.">↓ ? &nbsp; ↑ ? <button class="btn-link-inline" onclick="startSpeedCheck()">Measure</button></span>`;
}

// Sprint 9: the ONT reports each device's live Wi-Fi LINK rate, signal and
// association uptime. A link rate is not a byte rate - 866.7 Mbps is the
// negotiated radio speed, not how much data is moving - so it is labelled
// "link" to keep it unmistakable from the ↓/↑ throughput figures.
function renderDeviceLink(d) {
  const rx = d.link_rx_mbps;
  const rssi = d.rssi_dbm;
  if (rx == null && rssi == null) return "";

  const parts = [];
  if (rx != null) {
    const speed = rx >= 1000 ? `${(rx / 1000).toFixed(1)} Gbps` : `${Math.round(rx)} Mbps`;
    parts.push(`<span class="device-link-rate" title="Negotiated Wi-Fi link rate reported by your router (not download speed)">📶 ${speed} link</span>`);
  }
  if (rssi != null) {
    // dBm scale used by Wi-Fi tooling: >= -50 excellent, >= -60 good,
    // >= -70 fair, below that weak. (A -52 dBm reading is a STRONG signal, so it
    // must not be shown as three bars out of four.)
    const bars = rssi >= -50 ? "▂▄▆█"
               : rssi >= -60 ? "▂▄▆█"
               : rssi >= -67 ? "▂▄▆"
               : rssi >= -75 ? "▂▄"
               : "▂";
    parts.push(`<span class="device-rssi" title="Signal strength at the router: ${Math.round(rssi)} dBm">${bars} ${Math.round(rssi)} dBm</span>`);
  }
  return `<span class="device-link-block">${parts.join(" ")}</span>`;
}

// Runs the one-time speed check. It asks the user to keep using the network,
// because the measurement is their real traffic compared with the router's own
// figure - generating traffic ourselves would be a synthetic proxy.
window.startSpeedCheck = async function() {
  if (!window.pywebview?.api?.run_speed_check) return;
  const box = document.getElementById("speed-check-status");
  const say = (msg, cls) => {
    if (!box) return;
    box.className = "dhcp-status " + (cls || "");
    box.innerText = msg;
  };

  say("⏳ Measuring your router's speed unit… keep using the internet normally " +
      "for 20 seconds.", "warn");
  try {
    const res = await window.pywebview.api.run_speed_check();
    say(res.confirmed ? `✅ ${res.message}` : `Not confirmed yet: ${res.message}`,
        res.confirmed ? "ok" : "warn");
    if (res.confirmed) {
      await refreshDhcpNameStatus();
      loadInitialDevices(false);
    }
  } catch (e) {
    say("The speed check could not finish.", "warn");
  }
};

// Shows the one-time-check prompt only when the router measures per-device
// traffic but its unit is unconfirmed. Silent otherwise.
async function refreshSpeedCheckStatus() {
  const box = document.getElementById("speed-check-status");
  if (!box || !window.pywebview?.api?.get_speed_check_status) return;
  try {
    const info = await window.pywebview.api.get_speed_check_status();
    if (!info.needs_check) { box.className = "dhcp-status hidden"; return; }
    box.className = "dhcp-status warn";
    box.innerHTML = `⚡ ${escapeHtml(info.reason)} ` +
      `<button class="btn-link-inline" onclick="startSpeedCheck()">Run the 20-second check</button>`;
  } catch (e) {
    box.className = "dhcp-status hidden";
  }
}

// Modal Handlers for Device Tagging
window.openTagModal = function(ip, currentName, currentModel, mac) {
  document.getElementById("tag-ip").value = ip;
  const tagMacEl = document.getElementById("tag-mac");
  if (tagMacEl) tagMacEl.value = mac || "";
  document.getElementById("tag-ip-display").innerText = `${ip} (${mac || "--"})`;
  document.getElementById("tag-name-input").value = currentName || "My Phone";
  document.getElementById("tag-model-input").value = currentModel || "Vivo / Android";
  document.getElementById("tag-modal")?.classList.remove("hidden");
};

window.closeTagModal = function() {
  document.getElementById("tag-modal")?.classList.add("hidden");
};

window.applyPreset = function(name, model) {
  document.getElementById("tag-name-input").value = name;
  document.getElementById("tag-model-input").value = model;
};

window.saveDeviceTag = async function() {
  const ip = document.getElementById("tag-ip").value;
  const mac = document.getElementById("tag-mac")?.value || "";
  const name = document.getElementById("tag-name-input").value.trim();
  const model = document.getElementById("tag-model-input").value.trim();

  if (!name) return;

  if (window.pywebview?.api) {
    const res = await window.pywebview.api.tag_device(ip, name, model, "phone", mac);
    showFeedback(res.message);
    closeTagModal();
    loadInitialDevices();
  }
};

window.openBlockModal = function(ip, mac, name) {
  document.getElementById("block-device-ip").value = ip;
  document.getElementById("block-device-mac").value = mac;
  document.getElementById("block-device-name").value = name;
  document.getElementById("block-target-name").innerText = name || "Connected Device";
  document.getElementById("block-target-meta").innerText = `${mac} • ${ip}`;
  document.getElementById("block-modal")?.classList.remove("hidden");
};

window.closeBlockModal = function() {
  document.getElementById("block-modal")?.classList.add("hidden");
};

// Sprint 7: the ROUTER LINKED badge should take a new user to the login form,
// not to a console that cannot do anything without a password.
window.handleRouterBadgeClick = async function() {
  if (!window.pywebview?.api?.get_router_capabilities) { handleOpenRouter(); return; }
  try {
    const cap = await window.pywebview.api.get_router_capabilities();
    if (!cap.credentials_configured) {
      openRouterLoginModal();
      return;
    }
  } catch (e) { /* fall through to the console */ }
  handleOpenRouter();
};

window.confirmBlockDevice = async function() {
  const ip = document.getElementById("block-device-ip").value;
  const mac = document.getElementById("block-device-mac").value;
  const name = document.getElementById("block-device-name").value;

  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(mac);
    }
  } catch (e) {}

  closeBlockModal();

  if (window.pywebview?.api) {
    try {
      // Sprint 4: try the REAL router block first. It reports honestly and falls
      // back to the old firewall/clipboard path only when no login is configured.
      const capability = await window.pywebview.api.get_router_capabilities();
      const res = await window.pywebview.api.kick_device_router(mac, ip, name);

      if (res.ok) {
        showFeedback(res.message);
      } else if (res.error === "unverified") {
        // Router took the request but never confirmed it: do NOT say blocked.
        showFeedback(res.message);
      } else if (res.error === "no_credentials") {
        // No router login: nothing can be blocked. Say so and offer the login.
        showFeedback(`⚠️ ${res.message}`);
        openRouterLoginModal();
      } else {
        showFeedback(`❌ ${res.message || "Router did not accept the block."}`);
      }

      if (capability && !capability.credentials_configured) {
        showRouterSetupHint();
      }
      loadInitialDevices();
      refreshDhcpNameStatus();
      refreshRouterLoginButtonState();
    } catch (err) {
      console.error("Block error:", err);
      showFeedback("Error blocking device.");
    }
  }
};

// Sprint 4: nudge the user to configure router login so Kick becomes real.
function showRouterSetupHint() {
  const box = document.getElementById("action-feedback");
  if (box) setTimeout(() => {
    showFeedback("💡 Tip: add your router login in Settings to make 🚫 Kick actually disconnect devices.");
  }, 3200);
}

window.unblockDevice = async function(mac) {
  showFeedback(`Unblocking device (${mac})...`);
  if (!window.pywebview?.api) return;
  try {
    // Sprint 6: remove the real router rule first. The local flag alone would
    // clear the "BLOCKED" badge while the router still refuses the device.
    const res = await window.pywebview.api.unblock_device_router(mac, "");
    if (res.ok) {
      showFeedback(res.message || `✅ Device (${mac}) unblocked.`);
    } else if (res.error === "no_credentials") {
      // No router login: clear the local record and be explicit about limits.
      await window.pywebview.api.unblock_device(mac);
      showFeedback("⚠️ Cleared locally. Add your router login in Settings so " +
                   "future blocks/unblocks apply on the router itself.");
    } else {
      showFeedback(`❌ ${res.message || "The router did not accept the unblock."}`);
    }
    await loadInitialDevices();
  } catch (err) {
    console.error("Unblock error:", err);
    showFeedback("❌ Unblock failed.");
  }
};

window.executeRouterHardwareBlock = async function() {
  const mac = document.getElementById("block-device-mac").value;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(mac);
    }
  } catch (e) {}
  closeBlockModal();
  showFeedback(`📋 Copied MAC (${mac})! Opening Router MAC Filter page...`);
  if (window.pywebview?.api) {
    await window.pywebview.api.open_router_mac_filter(mac);
  }
};

// ---- Optimize: fastest DNS, ad blocking, background apps last (undoable) ----
async function refreshOptimizeState() {
  if (!window.pywebview?.api?.get_optimize_status) return null;
  try {
    const st = await window.pywebview.api.get_optimize_status();
    const label = document.getElementById("btn-optimize-label");
    if (label) label.innerText = st.active ? "Optimized ✓" : "Optimize";
    const undo = document.getElementById("btn-opt-undo");
    const run = document.getElementById("btn-opt-run");
    if (undo) undo.classList.toggle("hidden", !st.active);
    if (run) run.classList.toggle("hidden", !!st.active);
    const out = document.getElementById("optimize-result");
    if (out && st.active) {
      out.innerText = `Optimized on ${st.applied_at}:\n• ` + (st.summary || []).join("\n• ");
    }
    return st;
  } catch (e) { return null; }
}

window.openOptimizeModal = async function() {
  document.getElementById("optimize-result").innerText = "";
  document.getElementById("optimize-modal")?.classList.remove("hidden");
  await refreshOptimizeState();
};

window.closeOptimizeModal = function() {
  document.getElementById("optimize-modal")?.classList.add("hidden");
};

window.handleRunOptimize = async function() {
  const btn = document.getElementById("btn-opt-run");
  const out = document.getElementById("optimize-result");
  btn.disabled = true;
  btn.innerText = "⏳ Testing… (about 20 seconds)";
  out.innerText = "";
  try {
    const res = await window.pywebview.api.run_optimize(
      document.getElementById("opt-ads").checked,
      document.getElementById("opt-bg").checked);
    out.innerText = res.lines && res.lines.length ? "• " + res.lines.join("\n• ") : (res.message || "");
  } catch (e) {
    out.innerText = "Optimize failed: " + e;
  } finally {
    btn.disabled = false;
    btn.innerText = "⚡ Optimize now";
    const keep = out.innerText;
    await refreshOptimizeState();
    out.innerText = keep;
  }
};

window.handleUndoOptimize = async function() {
  const out = document.getElementById("optimize-result");
  out.innerText = "Undoing…";
  try {
    const res = await window.pywebview.api.undo_optimize();
    out.innerText = res.message;
  } catch (e) {
    out.innerText = "Undo failed: " + e;
  }
  const keep = out.innerText;
  await refreshOptimizeState();
  out.innerText = keep;
};

// Pause = switch off one app's internet (Windows Firewall). The app stays open.
window.pauseApp = async function(name) {
  if (!window.pywebview?.api) return;
  showFeedback(`Pausing ${name}'s internet...`);
  try {
    const res = await window.pywebview.api.pause_network_app(name);
    showFeedback(res.message);
    window.__ngAppsDrawnAt = 0;   // show the new state on the next poll
  } catch (err) {
    console.error("Pause error:", err);
  }
};

window.resumeApp = async function(name) {
  if (!window.pywebview?.api) return;
  showFeedback(`Turning ${name}'s internet back on...`);
  try {
    const res = await window.pywebview.api.resume_network_app(name);
    showFeedback(res.message);
    window.__ngAppsDrawnAt = 0;
  } catch (err) {
    console.error("Resume error:", err);
  }
};

window.stopApp = async function(pid, name) {
  showFeedback(`Closing ${name}...`);
  if (window.pywebview?.api) {
    try {
      const res = await window.pywebview.api.terminate_hog_app(name || pid);
      showFeedback(res.message);
    } catch (err) {
      console.error("Stop app error:", err);
    }
  }
};


async function handleDnsBenchmark() {
  showFeedback("Running live DNS benchmark across Google, Cloudflare, Quad9, and OpenDNS...");
  const results = await window.pywebview.api.benchmark_dns();
  let msg = "Real-Time DNS Latency Results:\n";
  results.forEach(r => {
    const ms = r.latency_ms !== null ? `${r.latency_ms} ms` : "Timeout";
    const star = r.is_fastest ? " 🏆 (Fastest!)" : "";
    msg += `• ${r.name} (${r.ip}): ${ms}${star}\n`;
  });
  showFeedback(msg);
}

async function handleFlushDns() {
  const res = await window.pywebview.api.flush_dns();
  showFeedback(res.message);
}

async function handleOpenRouter() {
  showFeedback("Opening In-App Router Console...");
  if (window.pywebview?.api) {
    const res = await window.pywebview.api.open_router_admin();
    if (res && res.in_app) {
      showFeedback(`In-App Router Console opened for ${res.url}`);
    }
  }
}

async function handleTerminateHog() {
  if (!activeHogApp) return;
  const res = await window.pywebview.api.terminate_hog_app(activeHogApp);
  showFeedback(res.message);
  document.getElementById("traffic-warning-box")?.classList.add("hidden");
}

async function launchFloatingPill() {
  const res = await window.pywebview.api.launch_floating_pill();
  showFeedback(res.message);
}

function showFeedback(text) {
  const box = document.getElementById("action-feedback");
  if (!box) return;
  box.classList.remove("hidden");
  box.innerText = text;
  setTimeout(() => { box.classList.add("hidden"); }, 5000);
}

function escapeHtml(str) {
  if (!str) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

// --- Speed Test Modal & Progress Handlers ---
window.openSpeedTestModal = function() {
  document.getElementById("speedtest-modal")?.classList.remove("hidden");
};

window.closeSpeedTestModal = function() {
  document.getElementById("speedtest-modal")?.classList.add("hidden");
};

let speedTestPoller = null;

window.executeSpeedTest = async function() {
  const btn = document.getElementById("btn-start-speedtest");
  const pingVal = document.getElementById("st-ping-val");
  const dlVal = document.getElementById("st-dl-val");
  const ulVal = document.getElementById("st-ul-val");
  const statusText = document.getElementById("st-status-text");
  const percentText = document.getElementById("st-percent-text");
  const progressBar = document.getElementById("st-progress-bar");
  const diagBox = document.getElementById("st-diagnosis-box");
  const diagText = document.getElementById("st-diagnosis-text");

  if (!window.pywebview?.api) return;

  btn.disabled = true;
  btn.innerText = "⏳ Testing...";
  diagBox?.classList.add("hidden");
  pingVal.innerText = "-- ms";
  dlVal.innerText = "0.0 Mbps";
  ulVal.innerText = "0.0 Mbps";
  progressBar.style.width = "5%";
  percentText.innerText = "5%";
  statusText.innerText = "Connecting to nearest Cloudflare edge node...";

  // Poll progress every 150ms
  speedTestPoller = setInterval(async () => {
    try {
      const p = await window.pywebview.api.get_speed_test_progress();
      if (!p) return;
      if (p.percent) {
        progressBar.style.width = `${p.percent}%`;
        percentText.innerText = `${p.percent}%`;
      }
      if (p.message) statusText.innerText = p.message;
      if (p.ping_ms) pingVal.innerText = `${p.ping_ms} ms`;
      if (p.current_dl_mbps) dlVal.innerText = `${p.current_dl_mbps} Mbps`;
      if (p.current_ul_mbps) ulVal.innerText = `${p.current_ul_mbps} Mbps`;
    } catch (e) {}
  }, 150);

  try {
    const res = await window.pywebview.api.run_speed_test();
    clearInterval(speedTestPoller);
    if (res && res.success) {
      pingVal.innerText = `${res.ping_ms} ms`;
      dlVal.innerText = `${res.download_mbps} Mbps`;
      ulVal.innerText = `${res.upload_mbps} Mbps`;
      progressBar.style.width = "100%";
      percentText.innerText = "100%";
      statusText.innerText = "Test Complete!";
      if (res.diagnosis && diagBox && diagText) {
        diagText.innerText = res.diagnosis;
        diagBox.classList.remove("hidden");
      }
      if (res.bufferbloat_grade) {
        const bbBox = document.getElementById("st-bufferbloat-container");
        const bbGrade = document.getElementById("st-bb-grade");
        const bbDelta = document.getElementById("st-bb-delta");
        const bbVerdict = document.getElementById("st-bb-verdict");
        if (bbBox && bbGrade && bbDelta && bbVerdict) {
          // Sprint 5: an unmeasured grade must never look like a passing one
          const measured = res.bufferbloat_measured !== false && res.bufferbloat_grade !== "N/A";
          bbGrade.innerText = measured ? `Grade ${res.bufferbloat_grade}` : "Not measured";
          const gClass = measured ? res.bufferbloat_grade.replace("+", "-plus") : "na";
          bbGrade.className = `bb-grade-badge grade-${gClass}`;
          bbDelta.innerText = measured
            ? `Loaded Ping: +${res.bufferbloat_delta_ms} ms (${res.loaded_ping_ms} ms under load)`
            : "Latency under load was not sampled on this run";
          bbVerdict.innerText = res.bufferbloat_verdict || "";
          bbBox.classList.remove("hidden");
        }
      }
    } else {
      statusText.innerText = res?.error || "Speed test failed.";
    }
  } catch (err) {
    clearInterval(speedTestPoller);
    statusText.innerText = "Error running speed test.";
  } finally {
    btn.disabled = false;
    btn.innerText = "🔄 Retest Speed";
  }
};



// Progressive 3-Tier UI Toggle (Everyday Simple <-> Advanced Technical)
// NOTE: `isAdvancedMode` is declared near the top of this file because the
// bandwidth-hogs renderer above reads it.

function applyAdvancedMode() {
  const sec = document.getElementById("advanced-tech-section");
  const btn = document.getElementById("btn-toggle-advanced");

  // Single source of truth: the wrapper holds every technical card
  // (Wi-Fi PHY/link rates/BSSID, speed ceiling, live counters, DNS tools).
  if (sec) {
    if (isAdvancedMode) {
      sec.classList.remove("hidden");
    } else {
      sec.classList.add("hidden");
    }
  }

  if (btn) {
    btn.innerText = isAdvancedMode ? "⚙️ Advanced: ON" : "⚙️ Advanced: OFF";
    btn.classList.toggle("active", isAdvancedMode);
    btn.setAttribute("aria-expanded", isAdvancedMode ? "true" : "false");
  }
}

window.toggleAdvancedMode = function() {
  isAdvancedMode = !isAdvancedMode;
  applyAdvancedMode();
  // Sprint 7: the apps card changes length between modes, so redraw it now
  // instead of waiting up to a second for the next poll.
  if (Array.isArray(window.__ngLastApps)) {
    updateTopHogsUI(window.__ngLastApps);
  }
  if (isAdvancedMode) {
    showFeedback("Technical diagnostics & power tools unlocked.");
  } else {
    showFeedback("Clean view restored.");
  }
};

// Plan vs. Reality Editor
window.promptEditPlanSpeed = async function() {
  if (!window.pywebview?.api) return;
  try {
    const cur = await window.pywebview.api.get_plan_speed() || 50;
    const val = prompt("Enter your subscribed internet plan speed in Mbps (e.g. 25, 50, 100):", cur);
    if (val && !isNaN(val)) {
      await window.pywebview.api.set_plan_speed(parseInt(val, 10));
      await updatePlanDiagnosticUI();
      showFeedback(`Internet plan set to ${val} Mbps. Headroom diagnostic updated.`);
    }
  } catch (e) {
    showFeedback("Failed to update plan speed.");
  }
};

// 1-Click ISP Outage Evidence Sheet Handlers
window.openOutageModal = async function() {
  document.getElementById("outage-modal")?.classList.remove("hidden");
  await loadOutageLogs();
};

window.closeOutageModal = function() {
  document.getElementById("outage-modal")?.classList.add("hidden");
};

async function loadOutageLogs() {
  if (!window.pywebview?.api) return;
  const tbody = document.getElementById("outage-table-body");
  if (!tbody) return;
  try {
    const logs = await window.pywebview.api.get_isp_evidence_log();
    if (!logs || logs.length === 0) {
      tbody.innerHTML = '<tr><td colspan="3" style="text-align: center; color: #64748b; padding: 14px;">No internet outages recorded yet. Connection has been stable!</td></tr>';
      return;
    }
    tbody.innerHTML = "";
    logs.forEach(l => {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td style="font-family: monospace; font-size: 10px; color: #94a3b8;">${escapeHtml(l.timestamp)}</td>
        <td style="color: ${l.event_type === 'ISP_OUTAGE' ? '#f87171' : '#fbbf24'}; font-weight: 700;">${escapeHtml(l.event_type)}</td>
        <td style="font-size: 11px;">${escapeHtml(l.details)}</td>
      `;
      tbody.appendChild(tr);
    });
  } catch (e) {}
}

window.copyOutageReport = async function() {
  if (!window.pywebview?.api) return;
  try {
    const logs = await window.pywebview.api.get_isp_evidence_log();
    let text = "====================================================\n";
    text += "     NetGuardian ISP Line Fault Incident Log        \n";
    text += "====================================================\n";
    text += `Generated: ${new Date().toLocaleString()}\n`;
    text += `Total Incidents Recorded: ${logs ? logs.length : 0}\n\n`;
    if (logs && logs.length > 0) {
      logs.forEach((l, i) => {
        text += `[${i + 1}] ${l.timestamp}\n`;
        text += `    Type: ${l.event_type}\n`;
        text += `    Details: ${l.details}\n\n`;
      });
      text += "Diagnostic Note: Local Wi-Fi router and computer interface were verified healthy during all events.\n";
    } else {
      text += "No line outages or severe latency spikes recorded.\n";
    }
    await navigator.clipboard.writeText(text);
    showFeedback("📋 Incident report copied to clipboard! Paste it to your ISP support.");
  } catch (e) {
    showFeedback("Report ready on screen.");
  }
};

window.handleClearOutageLog = async function() {
  if (!window.pywebview?.api) return;
  try {
    await window.pywebview.api.clear_isp_evidence_log();
    await loadOutageLogs();
    showFeedback("ISP incident log cleared.");
  } catch (e) {}
};

/* ============================================================
   Sprint 5 — Feature A: 24-hour latency sparkline
   Zero dependencies: builds inline SVG path data by hand.
   ============================================================ */

// Builds the SVG path for a latency series. Gaps (null = no sample) are
// rendered as visible breaks so an outage can never look like "low latency".
function buildSparklinePaths(series, width, height, maxValue) {
  const pts = [];
  const n = series.length;
  if (!n) return { line: "", area: "", gaps: [], points: 0 };

  const yFor = (v) => {
    const clamped = Math.max(0, Math.min(v, maxValue));
    return height - (clamped / maxValue) * height;
  };

  let line = "";
  let drawing = false;
  const gaps = [];
  let lastValidIdx = -1;

  for (let i = 0; i < n; i++) {
    const v = series[i];
    const x = n === 1 ? width / 2 : (i / (n - 1)) * width;

    if (v === null || v === undefined) {
      drawing = false;
      if (lastValidIdx >= 0 && i < n) {
        gaps.push({ x: x });
      }
      continue;
    }
    const y = yFor(v);
    line += `${drawing ? "L" : "M"}${x.toFixed(2)},${y.toFixed(2)} `;
    drawing = true;
    lastValidIdx = i;
    pts.push({ x, y, v });
  }

  // Area fill: close the path down to the baseline under the drawn line
  let area = "";
  if (pts.length > 1) {
    area = line + `L${pts[pts.length - 1].x.toFixed(2)},${height} L${pts[0].x.toFixed(2)},${height} Z`;
  }

  return { line: line.trim(), area, gaps, points: pts.length };
}

function renderSparkline(data) {
  const svg = document.getElementById("sparkline-svg");
  const sub = document.getElementById("sparkline-sub");
  const hint = document.getElementById("sparkline-hint");
  if (!svg) return;

  const series = (data && data.sparkline && data.sparkline.hop4) || [];
  const valid = series.filter((v) => v !== null && v !== undefined);

  // Two points is not a trend - require three real samples before drawing a line
  if (valid.length < 3) {
    svg.innerHTML = "";
    if (sub) {
      sub.innerText = data && data.count > 0
        ? `${data.count} sample(s) — need a few more minutes to draw a trend`
        : "No history yet — leave NetGuardian running to build a graph";
    }
    if (hint) hint.innerText = "";
    return;
  }

  const W = 600, H = 60;
  const peak = Math.max(...valid);
  // Round the top of the scale up so a flat line still has headroom
  const maxValue = Math.max(20, Math.ceil(peak * 1.15));

  const { line, area, gaps, points } = buildSparklinePaths(series, W, H, maxValue);

  let svgContent =
    `<line class="spark-baseline" x1="0" y1="${H}" x2="${W}" y2="${H}"></line>` +
    (area ? `<path class="spark-area" d="${area}"></path>` : "") +
    `<path class="spark-line" d="${line}"></path>`;

  // Outage markers: vertical dashed lines where samples are missing
  gaps.forEach((g) => {
    svgContent += `<line class="spark-gap" x1="${g.x.toFixed(2)}" y1="0" x2="${g.x.toFixed(2)}" y2="${H}"></line>`;
  });

  svg.innerHTML = svgContent;

  const avg = Math.round(valid.reduce((a, b) => a + b, 0) / valid.length);
  if (sub) {
    sub.innerText = `${points} minutes plotted • average ${avg} ms • peak ${Math.round(peak)} ms`;
  }
  if (hint) {
    const missing = series.length - valid.length;
    hint.innerText = missing > 0 ? `${missing} min without data` : "";
  }
}

// Plain-language answer to "did my internet misbehave while I slept?"
function renderOvernightCheck(overnight) {
  const box = document.getElementById("overnight-check");
  if (!box) return;

  if (!overnight || !overnight.samples) {
    box.className = "overnight-check";
    box.innerText = "🕓 Not enough history yet — leave NetGuardian running to check overnight stability.";
    return;
  }

  const outages = overnight.outages || 0;
  const avg = overnight.avg_ping;
  const avgTxt = avg != null ? `avg ${Math.round(avg)} ms` : "no ping data";
  const hours = overnight.label || "last 8 hours";

  if (outages === 0) {
    box.className = "overnight-check ok";
    box.innerText = `🟢 0 outages detected (${hours}) • ${avgTxt}. Connection stayed stable.`;
  } else if (outages <= 2) {
    box.className = "overnight-check warn";
    box.innerText = `⚠️ ${outages} brief drop(s) in the ${hours} • ${avgTxt}. Worth keeping an eye on.`;
  } else {
    const ranges = (overnight.outage_ranges || [])
      .slice(0, 3)
      .map((r) => `${new Date(r.start * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`)
      .join(", ");
    box.className = "overnight-check bad";
    box.innerText = `🔴 ${outages} connection drop(s) in the ${hours}${ranges ? ` (around ${ranges})` : ""} • ${avgTxt}. Tap “📄 ISP Report” to raise a ticket.`;
  }
}

async function refreshSparkline() {
  if (!window.pywebview?.api?.get_sparkline_data) return;
  try {
    const data = await window.pywebview.api.get_sparkline_data();
    renderSparkline(data);
    renderOvernightCheck(data && data.overnight);
  } catch (e) {
    console.error("Sparkline refresh error:", e);
  }
}

async function handleExportIspReport() {
  const btn = document.getElementById("btn-isp-report");
  if (!window.pywebview?.api?.export_isp_proof_report) return;
  if (btn) { btn.disabled = true; btn.innerText = "⏳ Building…"; }
  try {
    const res = await window.pywebview.api.export_isp_proof_report();
    if (res.ok) {
      showFeedback(`📄 ${res.message}  Verdict: ${res.verdict}`);
    } else {
      showFeedback(`❌ ${res.message || "Could not create the report."}`);
    }
  } catch (e) {
    showFeedback("❌ Report export failed.");
  } finally {
    if (btn) { btn.disabled = false; btn.innerText = "📄 ISP Report"; }
  }
}

/* ============================================================
   Sprint 7 — Router credentials modal
   Chain: save (DPAPI) -> test login -> refresh DHCP names -> reload devices
   ============================================================ */

function setRouterLoginStatus(message, tone) {
  const box = document.getElementById("rl-status");
  if (!box) return;
  box.className = `router-login-status ${tone || ""}`.trim();
  box.innerText = message;
}

window.openRouterLoginModal = async function() {
  const modal = document.getElementById("router-login-modal");
  if (!modal) return;

  // Pre-fill from what the app actually knows, never from a guess.
  const ipEl = document.getElementById("rl-ip");
  const userEl = document.getElementById("rl-username");
  const vendorEl = document.getElementById("rl-vendor");
  const hintEl = document.getElementById("rl-ip-hint");
  const passEl = document.getElementById("rl-password");

  if (passEl) passEl.value = "";

  try {
    if (window.pywebview?.api?.get_router_capabilities) {
      const cap = await window.pywebview.api.get_router_capabilities();
      if (ipEl && cap.gateway_ip) ipEl.value = cap.gateway_ip;
      if (hintEl) {
        hintEl.innerText = cap.gateway_ip
          ? `Detected gateway: ${cap.gateway_ip}`
          : "No gateway detected — check your Wi-Fi connection.";
      }
      if (userEl && cap.username) userEl.value = cap.username;
      if (vendorEl && cap.vendor && cap.vendor !== "unknown") vendorEl.value = cap.vendor;

      if (cap.credentials_configured) {
        setRouterLoginStatus(
          `Already signed in as "${cap.username}" (${cap.adapter_label}). ` +
          `Re-enter the password to change it.`, "ok");
        if (passEl) passEl.placeholder = "Password saved — leave blank to keep it";
      } else {
        setRouterLoginStatus(
          "Not signed in yet. Block buttons will fall back to copying the MAC address.", "warn");
      }
    }
  } catch (e) {
    if (hintEl) hintEl.innerText = "Could not read gateway details.";
  }

  modal.classList.remove("hidden");
};

window.closeRouterLoginModal = function() {
  document.getElementById("router-login-modal")?.classList.add("hidden");
};

// The whole point of this modal: save, prove it works, then make the device
// list show real names immediately.
window.handleSaveRouterLogin = async function() {
  if (!window.pywebview?.api) return;

  const ip = (document.getElementById("rl-ip")?.value || "").trim();
  const username = (document.getElementById("rl-username")?.value || "").trim();
  const password = document.getElementById("rl-password")?.value || "";
  const vendor = document.getElementById("rl-vendor")?.value || "";
  const saveBtn = document.getElementById("btn-rl-save");

  if (!ip) { setRouterLoginStatus("Enter your router's IP address.", "bad"); return; }
  if (!username) { setRouterLoginStatus("Enter the router username (usually admin).", "bad"); return; }
  if (!password) { setRouterLoginStatus("Enter the router password to sign in.", "bad"); return; }

  if (saveBtn) { saveBtn.disabled = true; saveBtn.innerText = "⏳ Saving…"; }

  try {
    const saved = await window.pywebview.api.save_router_credentials(username, password, vendor);
    if (!saved.ok) {
      setRouterLoginStatus(saved.message || "Could not save the credentials.", "bad");
      return;
    }

    setRouterLoginStatus("Password saved securely. Testing the login…", "");
    const test = await window.pywebview.api.test_router_login();

    if (!test.ok) {
      // Saved but not working: say exactly that. Do not claim success.
      setRouterLoginStatus(
        `Saved, but the login failed: ${test.message || test.error}. ` +
        `Check the password, or pick the right brand above.`, "bad");
      return;
    }

    setRouterLoginStatus("Login successful. Reading device names from your router…", "ok");
    const names = await window.pywebview.api.get_dhcp_client_names(true);

    if (names && names.count > 0) {
      setRouterLoginStatus(
        `✅ Connected. Your router named ${names.named} of ${names.count} device(s). ` +
        `Closing this window and refreshing the list…`, "ok");
    } else {
      setRouterLoginStatus(
        `✅ Login works, but the router returned no device names ` +
        `(${names?.error || "empty table"}). Block buttons will still work.`, "warn");
    }

    // Make it visible right away instead of waiting for the next poll
    await loadInitialDevices();
    refreshDhcpNameStatus();
    updateRouterLoginButton(true);

    setTimeout(() => closeRouterLoginModal(), 1600);
  } catch (err) {
    setRouterLoginStatus("Something went wrong while saving. Nothing was changed.", "bad");
    console.error("Router login error:", err);
  } finally {
    if (saveBtn) { saveBtn.disabled = false; saveBtn.innerText = "💾 Save & Test"; }
  }
};

window.handleClearRouterLogin = async function() {
  if (!window.pywebview?.api) return;
  try {
    const res = await window.pywebview.api.clear_router_credentials();
    setRouterLoginStatus(res.message || "Saved login removed.", res.ok ? "warn" : "bad");
    const passEl = document.getElementById("rl-password");
    if (passEl) { passEl.value = ""; passEl.placeholder = "Your router admin password"; }
    updateRouterLoginButton(false);
    refreshDhcpNameStatus();
  } catch (e) {
    setRouterLoginStatus("Could not remove the saved login.", "bad");
  }
};

// Reflects the real state on the header button so it is never misleading.
function updateRouterLoginButton(configured) {
  const btn = document.getElementById("btn-router-login");
  if (!btn) return;
  btn.classList.toggle("linked", !!configured);
  btn.innerText = configured ? "🔑 Router Linked" : "🔑 Router Login";
  btn.title = configured
    ? "Signed in to your router. Click to change the password."
    : "Sign in to your router so phone names and Block buttons actually work";
}

async function refreshRouterLoginButtonState() {
  if (!window.pywebview?.api?.get_router_capabilities) return;
  try {
    const cap = await window.pywebview.api.get_router_capabilities();
    updateRouterLoginButton(cap.credentials_configured);
  } catch (e) { /* leave the default label */ }
}
