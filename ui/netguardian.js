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
  loadUiPrefs();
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

  // Wired Device Meter availability + live connection check
  refreshWiredMeterUI();
  setInterval(() => refreshWiredMeterUI(), 6000);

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
    btn.textContent = "↑ Update available";
    btn.title = "Install NetGuardian v" + r.latest + ": downloads it, checks it is genuine, then restarts the app";
    btn.disabled = false;
    btn.classList.remove("hidden");
  } else {
    txt.textContent = "Update v" + r.latest + " is out (install it from the app)";
    txt.title = "Update available (v" + r.latest + ") - install it from the app, not from source";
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
  btn.textContent = "Downloading…";
  try {
    const r = await window.pywebview.api.apply_update();
    if (r && r.ok) {
      btn.textContent = "Restarting…";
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
    btn.textContent = "Update failed - try again";
  }
}

async function checkRouterStatus() {
  // The pill reflects the real state: "linked" only when a router login is saved.
  await refreshRouterLoginButtonState();
}

function setupEventListeners() {
  if (window.__ngListenersBound) return;      // called from two start-up paths
  window.__ngListenersBound = true;
  document.getElementById("hogs-container")?.addEventListener("click", handleAppsClick);
  document.getElementById("devices-container")?.addEventListener("click", handleDevicesClick);
  // Speed Test Modal
  document.getElementById("btn-open-speedtest")?.addEventListener("click", () => openSpeedTestModal());

  // Launch Desktop Floating Pill
  document.getElementById("btn-launch-pill")?.addEventListener("click", () => launchFloatingPill());

  // Airtime Contention Warning Buttons
  document.getElementById("btn-pause-hog")?.addEventListener("click", () => handlePauseHog());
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
    if (data.top_apps) {
      window.__ngLastApps = data.top_apps;
      window.__ngAppsStatus = data.top_apps_status || null;
    }
    updateHeroVerdictUI(data.relay_stages, data.bandwidth, data.wifi, data.verdict);
    if (data.top_apps) {
      // Readable list: redraw at most every 3 s, and never while the mouse is
      // over it (so the user can read a row and click its button).
      const list = document.getElementById("hogs-container");
      const hovering = list && list.matches(":hover");
      const nowMs = Date.now();
      if ((!hovering || window.__ngAppsForceRedraw) && nowMs - (window.__ngAppsDrawnAt || 0) >= APPS_REDRAW_MS) {
        window.__ngAppsDrawnAt = nowMs;
        window.__ngAppsForceRedraw = false;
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

const PILL_TEXT = { good: "All good", warn: "Slowdown found", bad: "Problem found", neutral: "Checking…" };

// Kept as a fallback for the split second before the first verdict arrives.
function legacyStagesToText(stages) {
  const h1 = stages?.hop1?.ms;
  const h4 = stages?.hop4?.ms;
  if (h1 == null && h4 == null) {
    return { tone: "bad", head: "Connection Disconnected", sub: "Cannot reach your router or the internet." };
  }
  return { tone: "neutral", head: "Measuring your connection…", sub: "First readings arrive in a few seconds." };
}

// The one app worth pausing: the busiest one that is allowed to be paused.
function busiestPausableApp() {
  const apps = window.__ngLastApps || [];
  return apps.find((a) => !a.is_paused && a.can_stop !== false &&
                          ((a.download_bps || 0) + (a.upload_bps || 0)) > 0) || null;
}

// "This PC -> Your Wi-Fi -> Internet company". Each box comes from verdict.nodes,
// which the backend only marks "ok" when a measurement supports it.
function renderBlameStrip(verdict) {
  const nodes = (verdict && verdict.nodes) || {};
  const words = {
    pc:   { ok: "Fine", slow: "Busy now", unknown: "Not sure yet" },
    wifi: { ok: "Fine", slow: "Slow now", unknown: "Not sure yet" },
    isp:  { ok: "Fine", slow: "Slow now", unknown: "Not sure yet" },
  };
  ["pc", "wifi", "isp"].forEach((key) => {
    const box = document.getElementById("blame-" + key);
    const label = document.getElementById("blame-" + key + "-status");
    const state = nodes[key] === "ok" || nodes[key] === "slow" ? nodes[key] : "unknown";
    if (box) box.dataset.state = state;
    if (label) {
      label.innerText = !verdict ? "Checking…"
        : (state === "slow" && verdict.tone === "bad" && key !== "pc") ? "Problem"
        : words[key][state];
    }
  });
}

// ONE primary button, chosen from the verdict's remedy and real app data.
function remedyPresentation(verdict) {
  const r = verdict && verdict.remedy;
  if (!r || !r.kind) return null;
  if (r.kind === "apps") {
    const app = busiestPausableApp();
    return app ? { label: `Pause ${app.name}`, kind: "apps", app: app.name }
               : { label: "See which apps are busy", kind: "apps", app: "" };
  }
  if (r.kind === "wifi_tips") return { label: "See quick Wi-Fi fixes", kind: "wifi_tips", app: "" };
  if (r.kind === "isp_report") {
    return { label: "Create a report for your internet company", kind: "isp_report", app: "" };
  }
  return r.label ? { label: r.label, kind: r.kind, app: "" } : null;
}

function renderVerdict(verdict, stages) {
  const card = document.getElementById("verdict");
  const pillText = document.getElementById("verdict-pill-text");
  const headEl = document.getElementById("hero-headline");
  const subEl = document.getElementById("hero-subline");
  const confEl = document.getElementById("verdict-confidence");
  const remedyEl = document.getElementById("btn-verdict-remedy");
  if (!headEl || !subEl) return;

  if (!verdict || !verdict.headline) {
    const fb = legacyStagesToText(stages);
    if (card) card.className = `card verdict-card state-${fb.tone}`;
    if (pillText) pillText.innerText = PILL_TEXT[fb.tone];
    headEl.innerText = fb.head;
    subEl.innerText = fb.sub;
    if (confEl) { confEl.className = "verdict-confidence low"; confEl.innerText = "Measuring"; }
    if (remedyEl) remedyEl.classList.add("hidden");
    renderBlameStrip(null);
    return;
  }

  const tone = PILL_TEXT[verdict.tone] ? verdict.tone : "neutral";
  if (card) card.className = `card verdict-card state-${tone}`;
  if (pillText) pillText.innerText = PILL_TEXT[tone];
  headEl.innerText = verdict.headline;
  subEl.innerText = verdict.detail || "";
  renderBlameStrip(verdict);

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
    const rem = remedyPresentation(verdict);
    if (rem) {
      remedyEl.classList.remove("hidden");
      remedyEl.innerText = rem.label;
      remedyEl.dataset.kind = rem.kind;
      remedyEl.dataset.app = rem.app;
    } else {
      remedyEl.classList.add("hidden");
      remedyEl.dataset.kind = "";
      remedyEl.dataset.app = "";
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

window.openWifiFixesModal = function() {
  document.getElementById("wifi-fixes-modal")?.classList.remove("hidden");
};
window.closeWifiFixesModal = function() {
  document.getElementById("wifi-fixes-modal")?.classList.add("hidden");
};

// Every remedy must lead somewhere real, or it should not be shown at all.
window.handleVerdictRemedy = function() {
  const btn = document.getElementById("btn-verdict-remedy");
  const kind = btn?.dataset.kind || "";
  const appName = btn?.dataset.app || "";

  if (kind === "isp_report") {
    handleExportIspReport();
  } else if (kind === "wifi_tips") {
    openWifiFixesModal();
  } else if (kind === "apps") {
    if (appName) {
      pauseApp(appName);
    } else {
      document.querySelector(".hogs-card")?.scrollIntoView({ behavior: "smooth", block: "center" });
      showFeedback("Pause or stop the busiest app below and watch the delay drop.");
    }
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

// Plain-English plan line. Each sentence comes straight from the backend's
// bottleneck classification; the long technical text stays in the tooltip.
const PLAN_NOTES = {
  CLEAN: ["Your Wi-Fi can carry your whole plan.", "text-green"],
  BORDERLINE: ["Your Wi-Fi is right at the edge of your plan speed.", "text-amber"],
  WIFI: ["From here, your Wi-Fi can't carry your full plan speed.", "text-red"],
  UNKNOWN: ["Can't tell yet whether your Wi-Fi can carry your plan.", "text-amber"],
  DISCONNECTED: ["Wi-Fi isn't connected, so this can't be checked.", "text-amber"],
};

async function updatePlanDiagnosticUI() {
  if (!window.pywebview?.api) return;
  try {
    const diag = await window.pywebview.api.get_plan_diagnostic();
    if (!diag) return;
    window.__ngPlanMbps = diag.plan_mbps;
    const valueEl = document.getElementById("plan-value");
    const descPlan = document.getElementById("hero-plan-desc");
    if (valueEl && !window.__ngPlanEditing) valueEl.innerText = `${diag.plan_mbps} Mbps`;
    if (descPlan) {
      const note = PLAN_NOTES[diag.bottleneck] || PLAN_NOTES.UNKNOWN;
      descPlan.innerText = note[0];
      descPlan.className = `plan-note ${note[1]}`;
      descPlan.title = diag.verdict || "";
    }
    updatePlanUse();
  } catch (e) {}
}

// "This PC is using about N% of your plan": only when both numbers are real.
function updatePlanUse() {
  const text = document.getElementById("plan-use-text");
  const fill = document.getElementById("plan-use-fill");
  if (!text || !fill) return;
  const dlBytes = window.__ngLastDlBytes;
  const plan = window.__ngPlanMbps;
  if (dlBytes == null || !plan) {
    text.innerText = "Waiting for a reading…";
    fill.style.width = "0%";
    return;
  }
  const pct = Math.min(100, Math.round(((dlBytes * 8) / 1e6 / plan) * 100));
  text.innerText = `This PC is using about ${pct}% of your plan`;
  fill.style.width = `${pct}%`;
}

// The telemetry fields are named *_bps but hold BYTES per second.
function mbpsParts(bytesPerSec) {
  if (bytesPerSec == null || isNaN(bytesPerSec)) return { num: "—", unit: "" };
  return { num: ((bytesPerSec * 8) / 1e6).toFixed(1), unit: "Mbps" };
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

  const dlM = mbpsParts(bw.download_formatted ? bw.download_bps : null);
  const ulM = mbpsParts(bw.upload_formatted ? bw.upload_bps : null);
  const setText = (id, v) => { const el = document.getElementById(id); if (el) el.innerText = v; };
  setText("hero-live-dl", dlM.num);
  setText("hero-live-dl-unit", dlM.unit);
  setText("hero-live-ul", ulM.num);
  setText("hero-live-ul-unit", ulM.unit);
  window.__ngLastDlBytes = bw.download_formatted ? bw.download_bps : null;
  updatePlanUse();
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
    diagIcon.className = "dot dot-green";
    overallBadge.className = "badge badge-green";
    overallBadge.innerText = stages.total_rtt_ms ? `Ping: ${Math.round(stages.total_rtt_ms)} ms` : "Fast";
  } else if (stages.overall_status === "warning") {
    diagBox.className = "diagnosis-bar diagnosis-amber";
    diagIcon.className = "dot dot-amber";
    overallBadge.className = "badge badge-amber";
    overallBadge.innerText = "Lag Detected";
  } else {
    diagBox.className = "diagnosis-bar diagnosis-red";
    diagIcon.className = "dot dot-red";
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
    sigText.className = wifi.signal_percent > 65 ? "text-green" : (wifi.signal_percent > 40 ? "text-amber" : "text-red");

    phyText.innerText = wifi.phy_type || "802.11";
    rxText.innerText = `${wifi.rx_mbps} Mbps`;
    txText.innerText = `${wifi.tx_mbps} Mbps`;
    bssidText.innerText = wifi.bssid || "Auto";
    ceilingVal.innerText = `${wifi.calculated_ceiling_mbps || 0} Mbps (${wifi.calculated_ceiling_mbytes || "0 MB/s"})`;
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
    window.__ngHogName = alertData.app_name;
    box.classList.remove("hidden");
    title.innerText = `${alertData.app_name} is using a lot of internet`;
    msg.innerText = alertData.message;
    btnPause.innerText = `Pause ${alertData.app_name}`;
    btnPause.classList.toggle("hidden", alertData.can_stop === false);
  } else {
    activeHogApp = null;
    window.__ngHogName = null;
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
    if (countBadge) {
      const ok = st.state === "running" || !st.state;
      countBadge.innerText = ok ? "0 active" : "Unavailable";
      countBadge.className = ok ? "count-pill neutral" : "count-pill warn";
    }
    return;
  }

  if (countBadge) {
    countBadge.className = "count-pill";
    countBadge.innerText = isAdvancedMode
      ? `${total} Monitored`
      : `Top ${visible.length} of ${total}`;
  }
  container.innerHTML = "";
  container.classList.toggle("simple-mode", !isAdvancedMode);

  visible.forEach(app => {
    const row = document.createElement("div");
    const isHog = !app.is_paused && !!window.__ngHogName && app.name === window.__ngHogName;
    row.className = "list-row hog-row" + (app.is_paused ? " is-paused" : isHog ? " is-hogging" : "");

    const pid = app.pid || (app.pids && app.pids[0]) || 0;
    const name = escapeHtml(app.name || "App");

    const badge = app.is_paused
      ? `<span class="badge badge-paused">Internet paused</span>`
      : (isHog ? `<span class="badge badge-hog">Using a lot</span>` : "");

    let actions;
    if (app.is_paused) {
      actions = `<button type="button" class="btn btn-sm btn-soft btn-resume-app" data-act="resume" data-name="${name}" title="Turn ${name}'s internet back on">Resume</button>`;
    } else if (app.can_stop === false) {
      actions = `<span class="badge-protected" title="Windows needs this app, so it can't be paused or closed">Protected</span>`;
    } else {
      actions =
        `<button type="button" class="btn btn-sm btn-pause-app" data-act="pause" data-name="${name}" title="Switch off ${name}'s internet. The app stays open.">Pause</button>` +
        `<button type="button" class="btn btn-sm btn-danger-hover btn-stop-app" data-act="stop" data-name="${name}" data-pid="${pid}" title="Close ${name} completely">Stop</button>`;
    }

    row.innerHTML = `
      <div class="row-left">
        <span class="row-icon" aria-hidden="true">${app.icon || "📦"}</span>
        <div class="row-info">
          <div class="row-name"><span>${name}</span>${badge}</div>
          <div class="row-meta">↓ ${escapeHtml(app.download_formatted)} · ↑ ${escapeHtml(app.upload_formatted)}</div>
        </div>
      </div>
      <div class="row-actions">${actions}</div>
    `;
    container.appendChild(row);
  });

  // Sprint 7: tell the user explicitly when rows are being held back
  if (!isAdvancedMode && total > visible.length) {
    const note = document.createElement("div");
    note.className = "hogs-simple-note";
    note.innerText = `Showing the ${visible.length} busiest apps. ` +
                     `Turn on Advanced to see all ${total}.`;
    container.appendChild(note);
  }
}

// One shared handler for the app buttons (names with apostrophes stay safe).
function handleAppsClick(e) {
  const btn = e.target.closest ? e.target.closest("button[data-act]") : null;
  if (!btn) return;
  const act = btn.dataset.act;
  const name = btn.dataset.name || "";
  if (act === "pause") pauseApp(name);
  else if (act === "resume") resumeApp(name);
  else if (act === "stop") stopApp(btn.dataset.pid || "", name);
}

// Real device-list controls. Block only appears when the router can really do it.
function handleDevicesClick(e) {
  const btn = e.target.closest ? e.target.closest("button[data-act]") : null;
  if (!btn) return;
  const d = btn.dataset;
  if (d.act === "tag") openTagModal(d.ip, d.name, d.model, d.mac);
  else if (d.act === "block") openBlockModal(d.ip, d.mac, d.name);
  else if (d.act === "unblock") unblockDevice(d.mac);
  else if (d.act === "router-block") blockOnRouterPage(d.mac);
  else if (d.act === "start-meter") startDeviceMeter(d.ip, d.mac);
  else if (d.act === "stop-meter") stopDeviceMeter();
}

async function startDeviceMeter(ip, mac) {
  try {
    if (window.pywebview?.api?.start_device_meter) {
      await window.pywebview.api.start_device_meter(ip, mac);
      window.__ngMeteredIp = ip;
      loadInitialDevices(false);
    }
  } catch (err) {
    console.error("Start meter error:", err);
  }
}

async function stopDeviceMeter() {
  try {
    if (window.pywebview?.api?.stop_device_meter) {
      await window.pywebview.api.stop_device_meter();
      window.__ngMeteredIp = null;
      loadInitialDevices(false);
    }
  } catch (err) {
    console.error("Stop meter error:", err);
  }
}

async function loadInitialDevices(sweepNow = false) {
  const container = document.getElementById("devices-container");
  const badge = document.getElementById("devices-count-badge");
  const scanBtn = document.getElementById("btn-refresh-devices");
  if (!container || !window.pywebview?.api) return;

  if (sweepNow && scanBtn) {
    scanBtn.innerText = "Scanning…";
    scanBtn.disabled = true;
    badge.innerText = "Scanning…";
  }

  try {
    // Ask the router what it can really do, so we never offer a Block that cannot work.
    try {
      if (window.pywebview.api.get_router_capabilities) {
        window.__ngCaps = await window.pywebview.api.get_router_capabilities();
      }
    } catch (e) { window.__ngCaps = null; }
    const canBlock = !!(window.__ngCaps && window.__ngCaps.can_block);

    const devices = await window.pywebview.api.scan_devices(sweepNow);
    const onlineDevices = devices.filter(d => d.is_online !== false);
    badge.innerText = `${onlineDevices.length} online`;
    // Expose the live count to history sampling without another IPC call
    window.__ngDeviceCount = onlineDevices.length;
    container.innerHTML = "";

    if (devices.length === 0) {
      container.innerHTML = `<div class="loading-state">No devices found on your Wi-Fi yet.</div>`;
      return;
    }

    sortDevices(devices, ngDeviceSort).forEach(d => {
      const row = document.createElement("div");
      row.className = "list-row device-row" + (d.is_blocked ? " is-blocked" : "");

      const icon = d.is_self ? "💻" : d.is_gateway ? "🌐"
                 : (d.is_tagged && d.type === "router") ? "📡" : "📱";

      let badgeHtml = "";
      if (d.is_self) badgeHtml = `<span class="badge badge-this-pc">This PC</span>`;
      else if (d.is_gateway) badgeHtml = `<span class="badge badge-router">Router</span>`;
      else if (d.router_origin) badgeHtml = `<span class="badge badge-soft">${escapeHtml(d.router_origin)}</span>`;
      if (d.is_blocked) badgeHtml += ` <span class="badge badge-blocked">Blocked</span>`;

      const online = d.is_online !== false;
      const statusHtml = `<span class="dot ${online ? "dot-green" : "dot-amber"}"></span>` +
        `<span>${escapeHtml(d.uptime || (online ? "Online" : "Linked"))}</span>`;
      const modelHtml = d.model ? `<span class="meta-dim">· ${escapeHtml(d.model)}</span>` : "";

      // Plain rates only when really measured; "unavailable" dashes are Advanced-only.
      let rate = renderLiveRate(d);
      if (rate.includes("device-rate-idle")) rate = `<span class="adv-only">${rate}</span>`;
      const techHtml = `<span class="adv-only meta-dim">${escapeHtml(d.ip)} • ${escapeHtml(d.mac)}${renderDiscoveryBadge(d)}</span>` +
        `<span class="adv-only">${renderDeviceLink(d)}</span>`;

      const attrs = `data-ip="${escapeHtml(d.ip)}" data-mac="${escapeHtml(d.mac || "")}" ` +
                    `data-name="${escapeHtml(d.name || "")}" data-model="${escapeHtml(d.model || "")}"`;
      let actions = "";
      if (!d.is_self) {
        actions += `<button type="button" class="link-btn" data-act="tag" ${attrs}>${d.is_tagged ? "Rename" : "Name it"}</button>`;
      }
      const blockable = !d.is_self && !d.is_gateway && d.mac && d.mac !== "--";
      if (blockable) {
        if (d.is_blocked) {
          actions += `<button type="button" class="btn btn-sm btn-soft" data-act="unblock" ${attrs} title="Let this device back onto your Wi-Fi">Unblock</button>`;
        } else if (canBlock) {
          actions += `<button type="button" class="btn btn-sm btn-danger-hover" data-act="block" ${attrs} title="Block this device from your Wi-Fi">Block</button>`;
        } else {
          actions += `<button type="button" class="link-btn" data-act="router-block" ${attrs} title="Opens your router's own page; the device address is copied for you">Block on router page</button>`;
        }
      }

      row.innerHTML = `
        <div class="row-left">
          <span class="row-icon" aria-hidden="true">${icon}</span>
          <div class="row-info">
            <div class="row-name"><span>${escapeHtml(String(d.name || "Connected device").replace(/\s*\(This PC\)\s*$/i, ""))}</span>${badgeHtml}</div>
            <div class="row-meta">${statusHtml}${modelHtml}${rate}${renderRatePending(d)}${techHtml}</div>
          </div>
        </div>
        <div class="row-actions">${actions}</div>
      `;
      container.appendChild(row);
    });
  } catch (err) {
    console.error("Error loading devices:", err);
  } finally {
    if (scanBtn) {
      scanBtn.innerText = "Scan now";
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
    box.innerText = "💡 Add your router login (optional, Huawei/Tenda) so phones show " +
                    "their real names instead of \"Smartphone\".";
  } else {
    box.className = "dhcp-status warn";
    box.innerText = `⚠️ Could not read the router's device list (${info.error || "unknown"}). ` +
                    "Names fall back to hardware lookup.";
  }
}

async function refreshDhcpNameStatus() {
  if (!window.pywebview?.api?.get_dhcp_client_names) return;
  try {
    let cap = window.__ngCaps;
    if (!cap && window.pywebview?.api?.get_router_capabilities) {
      try { cap = await window.pywebview.api.get_router_capabilities(); window.__ngCaps = cap; } catch (e) {}
    }
    const info = await window.pywebview.api.get_dhcp_client_names(false);
    // Keep the dashboard calm for users with unsupported routers (TP-Link, Asus, Netgear, etc.)
    if (cap && !cap.supported_for_login && !cap.credentials_configured) {
      renderDhcpNameStatus(null);
      return;
    }
    renderDhcpNameStatus(info);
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

// Renders live speed automatically for all connected devices.
function renderLiveRate(d) {
  const r = d.live_rate || {};
  const hasNums = (r.dl_bps !== null && r.dl_bps !== undefined) || (r.ul_bps !== null && r.ul_bps !== undefined);
  const hasDl = r.dl_bps !== null && r.dl_bps !== undefined && r.dl_bps > 0;
  const hasUl = r.ul_bps !== null && r.ul_bps !== undefined && r.ul_bps > 0;

  const isMeterAllOn = (typeof ngMasterMeterActive !== "undefined" && ngMasterMeterActive) || Boolean(window.__ngMasterMeterActive);
  if ((r.confidence === "measured" && hasNums) || hasDl || hasUl || (isMeterAllOn && d.is_online !== false && !d.is_gateway && !d.is_self)) {
    const kind = r.confidence === "measured" ? "measured" : "estimated";
    const dlStr = r.dl_formatted || (r.dl_bps != null ? `${Math.round(r.dl_bps)} B/s` : "0 B/s");
    const ulStr = r.ul_formatted || (r.ul_bps != null ? `${Math.round(r.ul_bps)} B/s` : "0 B/s");
    return `<span class="device-rate" title="${kind} live throughput">
      <span class="rate-dl">↓ ${escapeHtml(dlStr)}</span>
      <span class="rate-ul">↑ ${escapeHtml(ulStr)}</span>
    </span>`;
  }

  // Live Wi-Fi speed from router (e.g. Huawei 812 Mbps, 144 Mbps, 24 Mbps):
  // Renders clearly as Wi-Fi capacity so it's never confused with live downloading.
  if (d.link_rx_mbps != null && d.link_rx_mbps > 0) {
    const rx = Number(d.link_rx_mbps);
    const speed = rx >= 1000 ? `${(rx / 1000).toFixed(1)} Gbps` : `${Math.round(rx)} Mbps`;
    return `<span class="device-rate device-rate-link" title="Hardware Wi-Fi capacity (maximum physical connection speed with router)">📶 ${speed} capacity</span>`;
  }

  if (r.confidence === "unavailable" || (d.is_self && !hasNums)) {
    return `<span class="device-rate device-rate-idle" title="Live speed not reported by this router.">↓ — &nbsp; ↑ —</span>`;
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
    if (!cap.credentials_configured && cap.supported_for_login) {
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
    showFeedback("Tip: click “Link your router” at the top so Block can really keep a device off your Wi-Fi.");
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
      showFeedback("⚠️ Cleared locally. Add your router login (top of the screen) so " +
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
  closeBlockModal();
  await blockOnRouterPage(mac);
};

window.blockOnRouterPage = async function(mac) {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(mac);
    }
  } catch (e) {}
  showFeedback(`Copied the device address (${mac}). Opening your router's block page…`);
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
  btn.innerText = "Testing… (about 20 seconds)";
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
    btn.innerText = "Optimize now";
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
    window.__ngAppsForceRedraw = true;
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
    window.__ngAppsForceRedraw = true;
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

async function handlePauseHog() {
  if (!activeHogApp) return;
  await pauseApp(activeHogApp);
  document.getElementById("traffic-warning-box")?.classList.add("hidden");
}

async function launchFloatingPill() {
  const res = await window.pywebview.api.launch_floating_pill();
  showFeedback(res.message);
}

let feedbackTimer = null;
function showFeedback(text) {
  const box = document.getElementById("action-feedback");
  if (!box) return;
  box.classList.remove("hidden");
  box.innerText = text;
  clearTimeout(feedbackTimer);
  feedbackTimer = setTimeout(() => { box.classList.add("hidden"); }, 5000);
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
  btn.innerText = "Testing…";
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
    btn.innerText = "Test again";
  }
};



// Progressive 3-Tier UI Toggle (Everyday Simple <-> Advanced Technical)
// NOTE: `isAdvancedMode` is declared near the top of this file because the
// bandwidth-hogs renderer above reads it.

function applyAdvancedMode() {
  const sec = document.getElementById("advanced-tech-section");
  const sw = document.getElementById("advanced-switch");
  const label = document.getElementById("advanced-switch-label");

  // Single source of truth: the wrapper holds every technical card
  // (route map, 24-hour graph, Wi-Fi details, DNS tools).
  if (sec) sec.classList.toggle("hidden", !isAdvancedMode);
  if (sw) sw.checked = isAdvancedMode;
  if (label) label.classList.toggle("is-on", isAdvancedMode);
  document.body.classList.toggle("advanced-on", isAdvancedMode);
}

window.toggleAdvancedMode = function() {
  const sw = document.getElementById("advanced-switch");
  // The checkbox is the user's input; fall back to flipping if it is missing.
  isAdvancedMode = sw && typeof sw.checked === "boolean" ? sw.checked : !isAdvancedMode;
  applyAdvancedMode();
  // Sprint 7: the apps card changes length between modes, so redraw it now
  // instead of waiting up to a second for the next poll.
  if (Array.isArray(window.__ngLastApps)) {
    updateTopHogsUI(window.__ngLastApps);
  }
  if (isAdvancedMode) {
    refreshWiredMeterUI();
    document.getElementById("advanced-tech-section")?.scrollIntoView?.({ behavior: "smooth", block: "nearest" });
  }
};

// Plan editor: edits right where the plan is shown (no pop-up box).
window.promptEditPlanSpeed = async function() {
  if (!window.pywebview?.api) return;
  const box = document.getElementById("plan-display");
  if (!box || window.__ngPlanEditing) return;
  let cur = 50;
  try { cur = (await window.pywebview.api.get_plan_speed()) || 50; } catch (e) {}
  window.__ngPlanEditing = true;
  box.innerHTML =
    `<span>Your plan:</span>` +
    `<input id="plan-input" class="plan-input" type="number" min="1" max="10000" value="${Number(cur) || 50}" aria-label="Plan speed in Mbps">` +
    `<span>Mbps</span>` +
    `<button type="button" class="btn btn-sm btn-primary" id="btn-save-plan">Save</button>` +
    `<button type="button" class="btn-x" id="btn-cancel-plan" aria-label="Cancel">&times;</button>`;
  const input = box.querySelector("#plan-input");
  input.focus();
  input.select();
  const finish = () => {
    window.__ngPlanEditing = false;
    box.innerHTML =
      `<span>Your plan: <strong id="plan-value">${window.__ngPlanMbps || "—"} Mbps</strong></span>` +
      `<button type="button" class="plan-edit-btn" id="btn-edit-plan" onclick="promptEditPlanSpeed()" ` +
      `title="Change your internet plan speed" aria-label="Change your internet plan speed">` +
      `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg></button>`;
  };
  const save = async () => {
    const val = parseInt(input.value, 10);
    if (!(val > 0 && val <= 10000)) { input.focus(); return; }
    try {
      await window.pywebview.api.set_plan_speed(val);
      window.__ngPlanMbps = val;
      finish();
      await updatePlanDiagnosticUI();
      showFeedback(`Internet plan set to ${val} Mbps.`);
    } catch (e) {
      finish();
      showFeedback("Could not change the plan speed.");
    }
  };
  box.querySelector("#btn-save-plan").addEventListener("click", save);
  box.querySelector("#btn-cancel-plan").addEventListener("click", finish);
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter") save();
    else if (e.key === "Escape") finish();
  });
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
      tbody.innerHTML = '<tr><td colspan="3" class="evidence-empty">No outages recorded yet. Your connection has been stable.</td></tr>';
      return;
    }
    tbody.innerHTML = "";
    logs.forEach(l => {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td class="ev-time">${escapeHtml(l.timestamp)}</td>
        <td class="${l.event_type === 'ISP_OUTAGE' ? 'ev-kind-bad' : 'ev-kind-warn'}">${escapeHtml(l.event_type)}</td>
        <td>${escapeHtml(l.details)}</td>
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
    box.innerText = `🔴 ${outages} connection drop(s) in the ${hours}${ranges ? ` (around ${ranges})` : ""} • ${avgTxt}. Use “Create ISP report” above to raise a ticket.`;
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
  if (btn) { btn.disabled = true; btn.innerText = "Building…"; }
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
    if (btn) { btn.disabled = false; btn.innerText = "Create ISP report"; }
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

  if (saveBtn) { saveBtn.disabled = true; saveBtn.innerText = "Saving…"; }

  try {
    const saved = await window.pywebview.api.save_router_credentials(username, password, vendor, "http", ip);
    if (!saved.ok) {
      setRouterLoginStatus(saved.message || "Could not save the credentials.", "bad");
      return;
    }

    setRouterLoginStatus("Password saved securely. Testing the login…", "");
    const test = await window.pywebview.api.test_router_login(ip);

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
        `(${names?.error || "empty table"}). You can still open your router page.`, "warn");
    }

    // Make it visible right away instead of waiting for the next poll
    await loadInitialDevices();
    refreshDhcpNameStatus();
    refreshRouterLoginButtonState();

    setTimeout(() => closeRouterLoginModal(), 1600);
  } catch (err) {
    setRouterLoginStatus("Something went wrong while saving. Nothing was changed.", "bad");
    console.error("Router login error:", err);
  } finally {
    if (saveBtn) { saveBtn.disabled = false; saveBtn.innerText = "Save & test"; }
  }
};

window.handleClearRouterLogin = async function() {
  if (!window.pywebview?.api) return;
  const ip = (document.getElementById("rl-ip")?.value || "").trim();
  try {
    const res = await window.pywebview.api.clear_router_credentials(ip);
    setRouterLoginStatus(res.message || "Saved login removed.", res.ok ? "warn" : "bad");
    const passEl = document.getElementById("rl-password");
    if (passEl) { passEl.value = ""; passEl.placeholder = "Your router admin password"; }
    refreshRouterLoginButtonState();
    refreshDhcpNameStatus();
  } catch (e) {
    setRouterLoginStatus("Could not remove the saved login.", "bad");
  }
};

// The top-bar pill says "Router linked" when signed in, "Link your router" only when Huawei/Tenda
// can benefit from login, and calm "Router page" for all other routers.
function updateRouterLoginButton(configured, cap) {
  const pill = document.getElementById("badge-router-status");
  const text = document.getElementById("router-pill-text");
  const dot = document.getElementById("router-pill-dot");
  const canLogin = Boolean(cap && cap.supported_for_login);
  const label = configured
    ? "Router linked"
    : (canLogin ? "Link your router" : (cap?.gateway_brand ? `${cap.gateway_brand} page` : "Router page"));
  if (pill) {
    pill.classList.toggle("linked", !!configured);
    pill.classList.toggle("neutral", !configured && !canLogin);
    pill.title = configured
      ? "Signed in to your router. Click to open your router's page."
      : (canLogin
          ? "Click to sign in to your Huawei/Tenda router (optional)"
          : "Open your router's settings page inside NetGuardian");
  }
  if (text) text.innerText = label;
  if (dot) dot.className = configured ? "dot dot-green" : (canLogin ? "dot dot-amber" : "dot dot-neutral");
}

async function refreshRouterLoginButtonState() {
  if (!window.pywebview?.api?.get_router_capabilities) return;
  try {
    const cap = await window.pywebview.api.get_router_capabilities();
    window.__ngCaps = cap;
    updateRouterLoginButton(cap.credentials_configured, cap);
  } catch (e) { /* leave the default label */ }
}


// ---------------------------------------------------------------------------
// Day/Night, folding sections, device sort order (choices are saved by the app)
// ---------------------------------------------------------------------------
const NG_THEME_ORDER = ["auto", "light", "dark"];
const NG_THEME_LABEL = { auto: "Auto", light: "Day", dark: "Night" };
const NG_THEME_ICON = { auto: "🌓", light: "☀️", dark: "🌙" };
let ngTheme = "auto";
let ngDeviceSort = "smart";
let ngCollapsed = [];

function savePref(key, value) {
  try { window.pywebview?.api?.set_ui_pref?.(key, value); } catch (e) { /* not fatal */ }
}

function applyTheme(t) {
  ngTheme = NG_THEME_ORDER.includes(t) ? t : "auto";
  if (ngTheme === "auto") document.documentElement.removeAttribute("data-theme");
  else document.documentElement.setAttribute("data-theme", ngTheme);
  const icon = document.getElementById("theme-icon");
  const label = document.getElementById("theme-label");
  if (icon) icon.textContent = NG_THEME_ICON[ngTheme];
  if (label) label.textContent = NG_THEME_LABEL[ngTheme];
}

function cycleTheme() {
  const next = NG_THEME_ORDER[(NG_THEME_ORDER.indexOf(ngTheme) + 1) % NG_THEME_ORDER.length];
  applyTheme(next);
  savePref("theme", next);
}

function setCardCollapsed(card, collapsed, persist) {
  card.classList.toggle("collapsed", collapsed);
  const b = card.querySelector(":scope > .card-header .collapse-btn");
  if (b) {
    b.setAttribute("aria-expanded", String(!collapsed));
    b.title = collapsed ? "Show this section" : "Hide this section";
  }
  if (!persist) return;
  const id = card.id;
  ngCollapsed = ngCollapsed.filter(x => x !== id);
  if (collapsed) ngCollapsed.push(id);
  savePref("collapsed", ngCollapsed);
}

function setupCollapsibleCards() {
  document.querySelectorAll("#hogs-card, #devices-card, #route-map, #sparkline-card, #wifi-details, #isp-report")
    .forEach(card => {
      if (card.querySelector(":scope > .card-header .collapse-btn")) return;
      const header = card.querySelector(":scope > .card-header");
      if (!header) return;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "collapse-btn";
      btn.textContent = "▾";
      btn.setAttribute("aria-label", "Show or hide this section");
      btn.addEventListener("click", e => {
        e.stopPropagation();
        setCardCollapsed(card, !card.classList.contains("collapsed"), true);
      });
      header.appendChild(btn);
      card.classList.add("collapsible");
      header.addEventListener("click", e => {
        if (e.target.closest("button, select, a, input")) return;
        btn.click();
      });
      setCardCollapsed(card, ngCollapsed.includes(card.id), false);
    });
}

async function loadUiPrefs() {
  setupCollapsibleCards();
  try {
    const p = (await window.pywebview?.api?.get_ui_prefs?.()) || {};
    if (p.theme) applyTheme(p.theme); else applyTheme("auto");
    if (p.device_sort) {
      ngDeviceSort = p.device_sort;
      const sel = document.getElementById("device-sort");
      if (sel) sel.value = ngDeviceSort;
    }
    if (Array.isArray(p.collapsed)) {
      ngCollapsed = p.collapsed;
      document.querySelectorAll(".card.collapsible").forEach(c => setCardCollapsed(c, ngCollapsed.includes(c.id), false));
    }
  } catch (e) { applyTheme("auto"); }
}

function deviceRateTotal(d) {
  const r = d.live_rate || {};
  const dl = Number(r.dl_bps) || 0;
  const ul = Number(r.ul_bps) || 0;
  return dl + ul;
}

// Order: Online before offline; Smart elevates active hogs; Fastest sorts by real throughput.
function sortDevices(devices, mode) {
  const nameOf = d => String(d.name || "").trim().toLowerCase();
  const online = d => (d.is_online !== false ? 0 : 1);
  const pin = d => (d.is_self ? 0 : d.is_gateway ? 1 : 2);
  const capOf = d => Math.max(Number(d.link_rx_mbps) || 0, Number(d.link_tx_mbps) || 0);
  const list = devices.slice();

  list.sort((a, b) => {
    // 1. Online devices ALWAYS come before offline/linked devices
    const onlineDiff = online(a) - online(b);
    if (onlineDiff !== 0) return onlineDiff;

    if (mode === "fastest") {
      // Primary: Real active throughput (download + upload)
      const liveA = deviceRateTotal(a);
      const liveB = deviceRateTotal(b);
      if (liveB !== liveA) return liveB - liveA;

      // Secondary: Wi-Fi link speed / capacity
      const capA = capOf(a);
      const capB = capOf(b);
      if (capB !== capA) return capB - capA;

      // Tertiary: This PC first, Gateway second, then name
      return pin(a) - pin(b) || nameOf(a).localeCompare(nameOf(b));
    }

    if (mode === "name") {
      // This PC and Gateway pinned to top, then alphabetical A-Z
      const pinDiff = pin(a) - pin(b);
      if (pinDiff !== 0) return pinDiff;
      return nameOf(a).localeCompare(nameOf(b));
    }

    if (mode === "blocked") {
      const blockDiff = (b.is_blocked ? 1 : 0) - (a.is_blocked ? 1 : 0);
      if (blockDiff !== 0) return blockDiff;
      return pin(a) - pin(b) || nameOf(a).localeCompare(nameOf(b));
    }

    // Default: "smart"
    // 1. Any device with active data transfer (> 0 B/s) jumps to the top!
    const liveA = deviceRateTotal(a);
    const liveB = deviceRateTotal(b);
    const activeA = liveA > 0 ? 1 : 0;
    const activeB = liveB > 0 ? 1 : 0;
    if (activeB !== activeA) return activeB - activeA;
    if (liveB !== liveA) return liveB - liveA;

    // 2. This PC and Gateway
    const pinDiff = pin(a) - pin(b);
    if (pinDiff !== 0) return pinDiff;

    // 3. Link capacity
    const capDiff = capOf(b) - capOf(a);
    if (capDiff !== 0) return capDiff;

    // 4. Alphabetical
    return nameOf(a).localeCompare(nameOf(b));
  });

  return list;
}

function setDeviceSort(mode) {
  ngDeviceSort = mode;
  savePref("device_sort", mode);
  loadInitialDevices(false);
}

// =========================================================================
// Master Device Meter & Packet Helper Integration
// =========================================================================
let ngHelperPoller = null;
let ngMasterMeterActive = false;

function openHelperModal() {
  const m = document.getElementById("helper-modal");
  if (m) m.classList.remove("hidden");
  startHelperPoller();
}

function closeHelperModal() {
  const m = document.getElementById("helper-modal");
  if (m) m.classList.add("hidden");
  stopHelperPoller();
}

async function handleOpenHelperDownload() {
  try {
    if (window.pywebview && window.pywebview.api && window.pywebview.api.open_helper_download_page) {
      await window.pywebview.api.open_helper_download_page();
    } else {
      window.open("https://npcap.com/#download", "_blank");
    }
  } catch (e) {
    window.open("https://npcap.com/#download", "_blank");
  }
}

function startHelperPoller() {
  stopHelperPoller();
  const statusEl = document.getElementById("helper-detect-status");
  ngHelperPoller = setInterval(async () => {
    try {
      if (!window.pywebview || !window.pywebview.api || !window.pywebview.api.get_packet_helper_status) return;
      const res = await window.pywebview.api.get_packet_helper_status();
      if (res && res.installed) {
        stopHelperPoller();
        if (statusEl) {
          statusEl.className = "helper-detect-pill detected";
          statusEl.innerHTML = "✅ Packet Helper Detected! Starting Live Meter...";
        }
        setTimeout(async () => {
          closeHelperModal();
          await activateMasterMeter();
        }, 1200);
      }
    } catch (e) {}
  }, 1500);
}

function stopHelperPoller() {
  if (ngHelperPoller) {
    clearInterval(ngHelperPoller);
    ngHelperPoller = null;
  }
}

async function refreshWiredMeterUI() {
  const statusEl = document.getElementById("wired-meter-status");
  const btn = document.getElementById("btn-master-meter");
  if (!window.pywebview?.api?.get_device_meter_status) return;
  try {
    const st = await window.pywebview.api.get_device_meter_status();
    const med = st.connection_medium || {};
    const isWired = Boolean(med.is_wired);
    const adapter = med.adapter || "Network adapter";
    window.__ngIsWired = isWired;

    // Auto-stop meter if Ethernet cable was unplugged
    if (!isWired && ngMasterMeterActive) {
      if (window.__meterPollTimer) {
        clearInterval(window.__meterPollTimer);
        window.__meterPollTimer = null;
      }
      ngMasterMeterActive = false;
      window.__ngMasterMeterActive = false;
      try { await window.pywebview.api.stop_master_meter(); } catch (e) {}
      loadInitialDevices(false);
    }

    if (statusEl) {
      if (!isWired) {
        statusEl.className = "helper-detect-pill warn";
        statusEl.textContent = `🟡 Wi-Fi connected (${adapter}) — plug in an Ethernet cable to enable wired metering.`;
      } else if (st.helper_installed) {
        statusEl.className = "helper-detect-pill detected";
        statusEl.textContent = `🟢 Ethernet cable active (${adapter}) — ready for wired metering.`;
      } else {
        statusEl.className = "helper-detect-pill";
        statusEl.textContent = `🔵 Ethernet cable active (${adapter}) — free Npcap driver needed when turning ON.`;
      }
    }

    if (btn) {
      if (!isWired) {
        btn.className = "btn-meter disabled";
        btn.textContent = "🔌 Ethernet Required";
        btn.title = "Plug in an Ethernet cable first — running on Wi-Fi slows phones down";
      } else if (ngMasterMeterActive || st.state === "running") {
        ngMasterMeterActive = true;
        window.__ngMasterMeterActive = true;
        btn.className = "btn-meter active";
        btn.textContent = "⚡ Wired Meter: ON";
        btn.title = "Wired device metering active. Click to turn off.";
      } else {
        btn.className = "btn-meter";
        btn.textContent = "⚡ Wired Meter: OFF";
        btn.title = "Turn on live speed metering over wired Ethernet";
      }
    }
  } catch (e) {}
}

async function toggleMasterMeter() {
  const btn = document.getElementById("btn-master-meter");
  if (ngMasterMeterActive) {
    if (window.__meterPollTimer) {
      clearInterval(window.__meterPollTimer);
      window.__meterPollTimer = null;
    }
    try {
      if (window.pywebview?.api?.stop_master_meter) {
        await window.pywebview.api.stop_master_meter();
      }
    } catch (e) {}
    ngMasterMeterActive = false;
    window.__ngMasterMeterActive = false;
    if (btn) {
      btn.className = "btn-meter";
      btn.textContent = "⚡ Wired Meter: OFF";
      btn.title = "Turn on live speed metering over wired Ethernet";
    }
    loadInitialDevices(false);
    refreshWiredMeterUI();
  } else {
    try {
      if (window.pywebview?.api?.get_connection_medium) {
        const med = await window.pywebview.api.get_connection_medium();
        if (!med || !med.is_wired) {
          showFeedback("🔌 Plug in an Ethernet cable first — using this over Wi-Fi slows phones down.");
          refreshWiredMeterUI();
          return;
        }
      }
      if (window.pywebview?.api?.get_packet_helper_status) {
        const helper = await window.pywebview.api.get_packet_helper_status();
        if (!helper || !helper.installed) {
          openHelperModal();
          return;
        }
      }
    } catch (e) {}
    await activateMasterMeter();
  }
}

async function activateMasterMeter() {
  const btn = document.getElementById("btn-master-meter");
  try {
    if (window.pywebview?.api?.start_master_meter) {
      const res = await window.pywebview.api.start_master_meter();
      if (!res.ok) {
        if (res.state === "missing_helper") {
          openHelperModal();
          return;
        }
        if (res.state === "wifi_not_supported") {
          showFeedback(res.message || "🔌 Plug in an Ethernet cable first.");
          refreshWiredMeterUI();
          return;
        }
      }
    }
  } catch (e) {}
  ngMasterMeterActive = true;
  window.__ngMasterMeterActive = true;
  if (btn) {
    btn.className = "btn-meter active";
    btn.textContent = "⚡ Wired Meter: ON";
    btn.title = "Wired device metering active. Click to turn off.";
  }
  loadInitialDevices(false);
  refreshWiredMeterUI();

  if (!window.__meterPollTimer) {
    window.__meterPollTimer = setInterval(() => {
      if (ngMasterMeterActive) {
        loadInitialDevices(false);
      } else {
        clearInterval(window.__meterPollTimer);
        window.__meterPollTimer = null;
      }
    }, 1500);
  }
}
