/* Regression suite for the UI layer, run with plain node (no browser).

   There is no DOM in this sandbox, so the suite extracts the REAL functions from
   ui/netguardian.js and runs them against a small hand-built stub. That keeps
   the assertions honest: they test shipped code, not a copy of it.
*/
const fs = require("fs");
const path = require("path");

const ROOT = path.dirname(__dirname);
const js = fs.readFileSync(path.join(ROOT, "ui", "netguardian.js"), "utf8");

let ok = true;
function t(cond, msg, extra = "") {
  console.log((cond ? "PASS" : "FAIL") + " - " + msg + (extra ? "   " + extra : ""));
  ok = ok && cond;
}

// --- pull a real function body out of the shipped file ---
function grab(name) {
  const start = js.indexOf(`function ${name}(`);
  if (start < 0) throw new Error(`function ${name} not found in netguardian.js`);
  const from = js.slice(start - 6, start) === "async " ? start - 6 : start;
  let depth = 0, end = -1;
  for (let j = js.indexOf("{", start); j < js.length; j++) {
    if (js[j] === "{") depth++;
    else if (js[j] === "}") { depth--; if (depth === 0) { end = j + 1; break; } }
  }
  return js.slice(from, end);
}

// A deliberately small DOM stub. `innerHTML` accumulates appended rows so the
// suite can count what would actually be rendered, and classList mirrors the
// real API for the three methods the UI uses.
function makeEl(id) {
  const el = {
    id, innerText: "", className: "", disabled: false, value: "",
    children: [],
    // Assigning innerHTML replaces the subtree, exactly as the real DOM does.
    _html: "",
    get innerHTML() { return this._html; },
    set innerHTML(v) { this._html = v; if (v === "") this.children = []; },
    _classes: new Set(),
    dataset: {},
    classList: {
      add(c) { el._classes.add(c); },
      remove(c) { el._classes.delete(c); },
      toggle(c, force) {
        const on = force === undefined ? !el._classes.has(c) : !!force;
        if (on) el._classes.add(c); else el._classes.delete(c);
        return on;
      },
      contains(c) { return el._classes.has(c); },
    },
    appendChild(child) {
      el.children.push(child);
      el.innerHTML += child.innerHTML || "";
      return child;
    },
  };
  return el;
}

const elements = {};
global.document = {
  getElementById(id) {
    if (!elements[id]) elements[id] = makeEl(id);
    return elements[id];
  },
  createElement() { return makeEl("generated"); },
};
global.window = {};

eval([grab("buildSparklinePaths"), grab("renderSparkline"),
      grab("renderOvernightCheck"), grab("escapeHtml"),
      grab("renderDiscoveryBadge")].join("\n"));

// ===================================================================
console.log("=== SPARKLINE PATHS ===\n");
let r = buildSparklinePaths([10, 20, 30], 100, 50, 100);
t(r.points === 3, "3 samples -> 3 points");
t(r.line.startsWith("M"), "path starts with a move command");
t((r.line.match(/L/g) || []).length === 2, "two line segments");
t(r.area.endsWith("Z"), "area path closed");
t(parseFloat(r.line.split(",")[1]) < 50, "higher latency draws higher on screen");

r = buildSparklinePaths([10, null, 30], 100, 50, 100);
t(r.points === 2, "null sample skipped, not plotted as zero");
t(r.gaps.length >= 1, "null sample becomes a visible gap");
t((r.line.match(/M/g) || []).length === 2, "line restarts after a gap");

r = buildSparklinePaths([25], 100, 50, 100);
t(r.points === 1 && r.area === "", "single point: no misleading area");
t(buildSparklinePaths([], 100, 50, 100).points === 0, "empty series is safe");
r = buildSparklinePaths([10, 9999], 100, 50, 100);
t(!/-\d/.test(r.line), "out-of-range values clamped inside the viewBox");

// ===================================================================
console.log("\n=== SPARKLINE RENDER ===\n");
renderSparkline({ count: 0, sparkline: { hop4: [] } });
t(elements["sparkline-sub"].innerText.includes("No history yet"),
  "no history -> honest message, never an empty chart");
t(elements["sparkline-svg"].innerHTML === "", "no chart drawn with zero data");

renderSparkline({ count: 5, sparkline: { hop4: [40, null, 42] } });
t(elements["sparkline-sub"].innerText.includes("need a few more minutes"),
  "too few samples -> explains why there is no trend");

renderSparkline({ count: 120, sparkline: { hop4: [40, 45, null, 300, 55] } });
const svg = elements["sparkline-svg"].innerHTML;
t(svg.includes("spark-line"), "line rendered");
t(svg.includes("spark-gap"), "outage rendered as a dashed marker");
t(elements["sparkline-sub"].innerText.includes("average"), "average shown");
t(elements["sparkline-hint"].innerText.includes("without data"), "missing minutes disclosed");

// ===================================================================
console.log("\n=== OVERNIGHT HEALTH CHECK ===\n");
renderOvernightCheck(null);
t(elements["overnight-check"].innerText.includes("Not enough history"),
  "no data -> asks user to wait, does not claim health");

renderOvernightCheck({ samples: 480, outages: 0, avg_ping: 42 });
const e1 = elements["overnight-check"].innerText;
t(e1.includes("0 outages") && e1.includes("42 ms"), "clean night reported", e1);
t(elements["overnight-check"].className.includes("ok"), "clean night styled green");

renderOvernightCheck({ samples: 480, outages: 2, avg_ping: 51 });
t(elements["overnight-check"].className.includes("warn"), "2 drops is amber, not green");

renderOvernightCheck({ samples: 480, outages: 5, avg_ping: 88,
  outage_ranges: [{ start: 1732000000, end: 1732000900 }] });
const e3 = elements["overnight-check"].innerText;
t(e3.includes("5 connection drop"), "5 drops reported as serious", e3);
t(elements["overnight-check"].className.includes("bad"), "5 drops is red");
t(e3.includes("Create ISP report"), "points the user at the ISP report button");

// ===================================================================
console.log("\n=== DEVICE BADGES (Sprint 6) ===\n");
const badge = renderDiscoveryBadge({ discovery_source: "router_dhcp", named_by_router: true });
t(badge.includes("Router"), "router DHCP name badged as 'Router'");
t(badge.includes("📋"), "router-sourced badge uses the clipboard icon");
t(badge.includes("DHCP lease table"), "tooltip explains the source");
const mdnsBadge = renderDiscoveryBadge({ discovery_source: "mDNS/Bonjour" });
t(mdnsBadge.includes("mDNS") && mdnsBadge.includes("🔎"), "mDNS badge unchanged");
t(renderDiscoveryBadge({}) === "", "no source -> no badge");

// ===================================================================
console.log("\n=== BUFFERBLOAT BADGE ===\n");
const bb = js.slice(js.indexOf("if (res.bufferbloat_grade)"));
t(bb.includes('"N/A"'), "UI checks for the N/A grade");
t(bb.includes("Not measured"), "unmeasured grade labelled 'Not measured'");
t(bb.includes('"na"'), "unmeasured grade uses the neutral style");
t(js.includes('res.error === "unverified"'), "UI handles the 'unverified' kick outcome");

// ===================================================================
console.log("\n=== DHCP NAME STATUS (Sprint 6) ===\n");
eval([grab("renderDhcpNameStatus")].join("\n"));
renderDhcpNameStatus(null);
t(elements["dhcp-name-status"].className.includes("hidden"), "no info -> status hidden");
renderDhcpNameStatus({ state: "ok", count: 6, named: 4 });
t(elements["dhcp-name-status"].innerText.includes("named 4 of 6"),
  "reports how many devices the router named", elements["dhcp-name-status"].innerText);
renderDhcpNameStatus({ state: "idle", error: "no_credentials" });
t(elements["dhcp-name-status"].innerText.includes("Add your router login"),
  "no credentials -> tells the user how to fix it");
renderDhcpNameStatus({ state: "error", error: "no_dhcp_endpoint" });
t(elements["dhcp-name-status"].innerText.includes("Could not read"),
  "failure -> explains names fall back");
t(elements["dhcp-name-status"].className.includes("warn"), "failure styled as a warning");

// ===================================================================
console.log("\n=== KICK FLOW CONTRACT ===\n");
t(js.includes("get_router_capabilities"), "kick flow checks router capability");
t(js.includes("kick_device_router"), "kick flow calls the real router endpoint");
t(js.includes('res.error === "no_credentials"') && js.includes("openRouterLoginModal()"),
  "no router login -> says NOT blocked and offers the login");
t(!js.includes("api.block_device("), "no PC-only firewall 'block' remains");

// ===================================================================
// Sprint 7: Simple Mode app limiting + router login modal
// ===================================================================
console.log("\n=== SIMPLE MODE APP LIMIT ===\n");

const apps9 = Array.from({ length: 9 }, (_, i) => ({
  name: `App${i + 1}`, icon: "📦", pid: 100 + i, pids: [100 + i],
  connections: 3, download_bps: 1000 * (9 - i), upload_bps: 0,
  download_formatted: "1.0 KB/s", upload_formatted: "0 B/s", is_paused: false,
}));

eval([
  "const SIMPLE_MODE_APP_LIMIT = 3;",   // must mirror the shipped constant
  grab("selectAppsForMode"),
  grab("updateTopHogsUI"),
].join("\n"));

t(/const SIMPLE_MODE_APP_LIMIT = 3;/.test(js),
  "shipped limit constant is 3 (matches this test)");
t(selectAppsForMode(apps9, false).length === 3, "Simple Mode shows exactly 3 apps");
t(selectAppsForMode(apps9, true).length === 9, "Advanced Mode shows all 9 apps");
t(selectAppsForMode(apps9, false)[0].name === "App1",
  "top app is the busiest (backend already sorted)");
t(selectAppsForMode(null, false).length === 0, "null app list is safe");
t(selectAppsForMode([], true).length === 0, "empty list is safe");
t(selectAppsForMode([apps9[0], apps9[1]], false).length === 2,
  "fewer than 3 apps -> shows what exists");

// render in simple mode
isAdvancedMode = false;
document.getElementById("hogs-container").innerHTML = "";
updateTopHogsUI(apps9);
const rows = document.getElementById("hogs-container").children;
const html = document.getElementById("hogs-container").innerHTML;
t(rows.length === 4, "simple mode renders 3 app rows + 1 note", rows.length + " children");
t(html.includes("btn-stop-app"), "rows are the real actionable ones");
const note = rows[rows.length - 1];
t(note.innerText.includes("see all 9"), "discloses that rows are held back",
  note.innerText);
t(note.className === "hogs-simple-note", "note uses its own style");
t(elements["hogs-count-badge"].innerText.includes("Top 3 of 9"), "badge says Top 3 of 9",
  elements["hogs-count-badge"].innerText);

// render in advanced mode
isAdvancedMode = true;
document.getElementById("hogs-container").innerHTML = "";
updateTopHogsUI(apps9);
const htmlAdv = document.getElementById("hogs-container").innerHTML;
const rowsAdv = document.getElementById("hogs-container").children;
t(rowsAdv.length === 9, "advanced mode renders all 9 rows", rowsAdv.length + " children");
t((htmlAdv.match(/btn-stop-app/g) || []).length === 9, "every row has a Stop button");
t(!htmlAdv.includes("hogs-simple-note"), "no 'held back' note in advanced mode");
t(elements["hogs-count-badge"].innerText.includes("9 Monitored"), "badge says 9 Monitored");

// empty state must not claim anything
isAdvancedMode = false;
updateTopHogsUI([]);
t(document.getElementById("hogs-container").innerHTML.includes("No app is using the internet"),
  "empty list -> honest empty state");
window.__ngAppsStatus = { state: "needs_admin" };
updateTopHogsUI([]);
t(document.getElementById("hogs-container").innerHTML.includes("click Yes when Windows asks"),
  "no admin -> explains how to allow it, shows no numbers");
window.__ngAppsStatus = null;
t(!js.includes("execute_speed_boost") && !js.includes("updater.py"),
  "Speed Boost and dev updater are gone");
isAdvancedMode = true;
updateTopHogsUI([{ name: "game.exe", download_bps: 0, upload_bps: 0, download_formatted: "0 B/s",
                   upload_formatted: "0 B/s", is_paused: true, can_stop: false }]);
const pausedHtml = document.getElementById("hogs-container").innerHTML;
t(pausedHtml.includes("Resume") && pausedHtml.includes("Internet paused"),
  "a paused app shows 'Internet paused' and a Resume button");
isAdvancedMode = false;

// ===================================================================
console.log("\n=== ROUTER LOGIN MODAL ===\n");
t(js.includes("save_router_credentials"), "modal saves credentials via the bridge");
t(js.includes("test_router_login"), "saves then TESTS the login");
t(js.includes("get_dhcp_client_names(true)"), "forces a DHCP refresh after login");
t(js.includes("openRouterLoginModal"), "modal opener exists");
t(js.includes("handleClearRouterLogin"), "user can forget the saved login");
t(js.includes("handleRouterBadgeClick"), "header badge routes to the login form");

// the success path must require a real login result, not just a save
const saveFn = js.slice(js.indexOf("window.handleSaveRouterLogin"));
const body = saveFn.slice(0, saveFn.indexOf("window.handleClearRouterLogin"));
t(body.includes("if (!test.ok)"), "a failed login test is NOT reported as success");
t(body.includes("Saved, but the login failed"), "failure message is explicit");
t(body.indexOf("test_router_login") < body.indexOf("get_dhcp_client_names"),
  "login is tested before reading names");
t(body.includes("finally"), "button re-enabled even when it throws");

// password must never be pre-filled from storage
t(!js.includes("passEl.value = cap.password"), "password is never pre-filled from storage");


// ===================================================================
// Sprint 8a: plain-English verdict rendering
// ===================================================================
console.log("\n=== VERDICT RENDERING ===\n");

eval([
  'const PILL_TEXT = { good: "All good", warn: "Slowdown found", bad: "Problem found", neutral: "Checking\u2026" };',
  "let lastEvidenceSignature = '';",
  grab("legacyStagesToText"),
  grab("busiestPausableApp"),
  grab("renderBlameStrip"),
  grab("remedyPresentation"),
  grab("renderVerdict"),
  grab("renderVerdictEvidence"),
].join("\n"));

renderVerdict({ headline: "Your line is fine; the Wi-Fi air is busy.",
                detail: "Your PC is barely using the network.",
                tone: "warn", confidence: "medium",
                evidence: [{ label: "PC \u2192 router", value: "60 ms" }],
                remedy: { kind: "wifi_tips", label: "\u{1F4F6} What to do about it" } });

t(elements["hero-headline"].innerText.includes("air is busy"),
  "headline rendered verbatim from the backend", elements["hero-headline"].innerText);
t(elements["hero-subline"].innerText.includes("barely using"),
  "detail sentence rendered");
t(elements["verdict-confidence"].innerText === "Likely",
  "medium confidence labelled 'Likely', not overstated",
  elements["verdict-confidence"].innerText);
t(elements["verdict-confidence"].className.includes("medium"), "medium confidence styled");
t(elements["btn-verdict-remedy"].innerText.includes("Wi-Fi fixes"),
  "Wi-Fi verdict -> the one primary button opens the Wi-Fi fixes");
t(elements["btn-verdict-remedy"]._classes.has("hidden") === false,
  "remedy button visible when a remedy exists");

renderVerdict({ headline: "Everything looks healthy.", detail: "No delay found.",
                tone: "good", confidence: "high", evidence: [], remedy: null });
t(elements["verdict-confidence"].innerText === "High confidence",
  "high confidence stated plainly");
t(elements["btn-verdict-remedy"]._classes.has("hidden") === true,
  "no remedy -> button hidden (never a dead button)");

// A missing verdict must fall back to vague, never to a number.
renderVerdict(null, { hop1: { ms: 4 }, hop4: { ms: 48 } });
t(elements["hero-headline"].innerText.includes("Measuring"),
  "no verdict yet -> 'Measuring', not a fabricated figure",
  elements["hero-headline"].innerText);
t(!/\d+\s*ms/.test(elements["hero-subline"].innerText),
  "fallback text contains no invented ping number",
  elements["hero-subline"].innerText);

renderVerdict(null, { hop1: { ms: null }, hop4: { ms: null } });
t(elements["hero-headline"].innerText.includes("Disconnected"),
  "truly dead link still says disconnected");

// Evidence grid
elements["verdict-evidence-grid"].innerHTML = "";
renderVerdictEvidence([
  { label: "Wi-Fi signal", value: "82%" },
  { label: "Link ceiling", value: "unknown" },
]);
const items = document.getElementById("verdict-evidence-grid").children;
t(items.length === 2, "one tile per evidence item", items.length);
t(items[0].innerHTML.includes("82%"), "measured value shown");
t(items[1].innerHTML.includes("unknown"), "unknown is labelled, not blanked");
t(items[1].innerHTML.includes("ev-value unknown"), "unknown value is styled distinctly");

// The remedy dispatcher must map to real handlers
t(js.includes('kind === "isp_report"'), "isp_report remedy routes to the ISP report");
t(js.includes('kind === "wifi_tips"'), "wifi_tips remedy routes to real guidance");
t(js.includes('kind === "apps"'), "apps remedy pauses the busiest app (or scrolls to the apps card)");
t(js.includes("toggleVerdictEvidence"), "'Why?' evidence toggle exists");


// ===================================================================
// Sprint 9: router-reported link rate + signal per device
// ===================================================================
console.log("\n=== DEVICE LINK RATE (Sprint 9) ===\n");

eval([grab("renderDeviceLink")].join("\n"));

let link = renderDeviceLink({ link_rx_mbps: 866.7, rssi_dbm: -52 });
t(link.includes("867 Mbps") || link.includes("866"), "link rate rendered", link);
t(link.includes("link"), "labelled as a LINK rate, so it is never read as KB/s");
t(link.includes("-52 dBm"), "RSSI rendered in dBm");
t(link.includes("▂▄▆█"), "strong signal (-52 dBm) shows four bars");

link = renderDeviceLink({ link_rx_mbps: 1200, rssi_dbm: -61 });
t(link.includes("1.2 Gbps"), "rates above 1000 Mbps shown in Gbps", link);
t(link.includes("▂▄▆ ") && !link.includes("▂▄▆█"), "good signal (-61 dBm) shows three bars");

link = renderDeviceLink({ link_rx_mbps: 144.0, rssi_dbm: -78 });
t(link.includes("▂ "), "weak signal shows one bar", link);

t(renderDeviceLink({}) === "", "no link data -> nothing rendered");
t(renderDeviceLink({ link_rx_mbps: null, rssi_dbm: null }) === "",
  "null values render nothing, never a fake rate");
link = renderDeviceLink({ link_rx_mbps: 300 });
t(link.includes("300 Mbps") && !link.includes("dBm"),
  "rate without signal still renders (partial data)");

// ===================================================================
// Sprint 10a: router reports a speed but its unit is unconfirmed
// ===================================================================
console.log("\n=== PENDING SPEED UNIT (Sprint 10a) ===\n");

eval([grab("renderRatePending")].join("\n"));

let pend = renderRatePending({ rate_unit_pending: true });
t(pend.includes("↓ ? "), "an unconfirmed unit renders a question mark", pend);
t(pend.includes("↑ ? "), "on both directions");
t(!/\d+(\.\d+)?\s*(KB|MB|B)\/s/.test(pend),
  "no plausible-looking byte rate is ever rendered while the unit is unknown");
t(pend.includes("Measure"), "the row offers the one-time measurement");

t(renderRatePending({ rate_unit_pending: false }) === "",
  "a confirmed router renders nothing here (the real rate takes over)");
t(renderRatePending({}) === "", "absent flag renders nothing");

const js2 = fs.readFileSync(path.join(ROOT, "ui", "netguardian.js"), "utf8");
t(js2.includes("async function refreshSpeedCheckStatus"),
  "the app asks the backend whether a check is actually needed");
t(js2.includes("get_speed_check_status"), "using the real bridge method");
t(js2.includes("run_speed_check"), "and runs the real check method");
const html2 = fs.readFileSync(path.join(ROOT, "ui", "netguardian.html"), "utf8");
t(html2.includes('id="speed-check-status"'),
  "the banner has a real DOM id (no orphan reference)");

// ===================================================================
// Phase 2: blame strip + ONE primary button, all from real verdict data
// ===================================================================
console.log("\n=== BLAME STRIP + PRIMARY BUTTON (Phase 2) ===\n");

const box = (k) => elements["blame-" + k].dataset.state;
const label = (k) => elements["blame-" + k + "-status"].innerText;

window.__ngLastApps = [
  { name: "Steam", download_bps: 900000, upload_bps: 1000, is_paused: false, can_stop: true },
  { name: "Chrome", download_bps: 100000, upload_bps: 1000, is_paused: false, can_stop: true },
];
renderVerdict({ headline: "This PC is using the Wi-Fi heavily.", detail: "x", tone: "warn",
                confidence: "high", blame: "pc", nodes: { pc: "slow", wifi: "ok", isp: "ok" },
                evidence: [], remedy: { kind: "apps", label: "x" } });
t(box("pc") === "slow" && box("wifi") === "ok" && box("isp") === "ok",
  "the box at fault is highlighted, the others are not");
t(label("pc") === "Busy now", "busy PC wording", label("pc"));
t(elements["btn-verdict-remedy"].innerText === "Pause Steam",
  "this PC busy -> the primary button pauses the BUSIEST app", elements["btn-verdict-remedy"].innerText);
t(elements["btn-verdict-remedy"].dataset.app === "Steam", "the button remembers which app to pause");
t(elements["verdict"].className.includes("state-warn"), "card colour follows the verdict tone");

// the busiest app is protected -> the next pausable one, never a protected one
window.__ngLastApps = [
  { name: "System", download_bps: 900000, upload_bps: 0, is_paused: false, can_stop: false },
  { name: "Chrome", download_bps: 100000, upload_bps: 0, is_paused: false, can_stop: true },
];
renderVerdict({ headline: "h", detail: "d", tone: "warn", confidence: "high", blame: "pc",
                nodes: { pc: "slow", wifi: "ok", isp: "ok" }, evidence: [], remedy: { kind: "apps" } });
t(elements["btn-verdict-remedy"].innerText === "Pause Chrome", "protected apps are never offered for pausing");

// no pausable app known -> an honest pointer, not a made-up app name
window.__ngLastApps = [];
renderVerdict({ headline: "h", detail: "d", tone: "warn", confidence: "high", blame: "pc",
                nodes: { pc: "slow", wifi: "ok", isp: "ok" }, evidence: [], remedy: { kind: "apps" } });
t(elements["btn-verdict-remedy"].innerText === "See which apps are busy" &&
  elements["btn-verdict-remedy"].dataset.app === "",
  "no app data -> 'See which apps are busy', no invented app");

renderVerdict({ headline: "h", detail: "d", tone: "warn", confidence: "medium", blame: "wifi",
                nodes: { pc: "ok", wifi: "slow", isp: "ok" }, evidence: [],
                remedy: { kind: "wifi_tips", label: "x" } });
t(box("wifi") === "slow" && label("wifi") === "Slow now", "Wi-Fi at fault is highlighted");
t(elements["btn-verdict-remedy"].dataset.kind === "wifi_tips", "Wi-Fi -> Wi-Fi tips button");

renderVerdict({ headline: "h", detail: "d", tone: "bad", confidence: "high", blame: "isp",
                nodes: { pc: "ok", wifi: "ok", isp: "slow" }, evidence: [],
                remedy: { kind: "isp_report", label: "x" } });
t(box("isp") === "slow", "internet company at fault is highlighted");
t(label("isp") === "Problem", "a serious ISP problem says 'Problem'", label("isp"));
t(elements["btn-verdict-remedy"].dataset.kind === "isp_report" &&
  elements["btn-verdict-remedy"].innerText.includes("internet company"),
  "internet company -> ISP report button");
t(elements["verdict"].className.includes("state-bad"), "bad verdict is styled as a problem");

renderVerdict({ headline: "Everything looks healthy.", detail: "d", tone: "good", confidence: "high",
                blame: "none", nodes: { pc: "ok", wifi: "ok", isp: "ok" }, evidence: [], remedy: null });
t(elements["btn-verdict-remedy"]._classes.has("hidden"), "healthy -> no button at all");
t(box("pc") === "ok" && box("wifi") === "ok" && box("isp") === "ok" && label("wifi") === "Fine",
  "healthy -> all three boxes ok");

// unknown stays unknown: never painted "Fine" without a measurement
renderVerdict({ headline: "h", detail: "d", tone: "neutral", confidence: "low", blame: "unknown",
                nodes: { pc: "unknown", wifi: "unknown", isp: "unknown" }, evidence: [], remedy: null });
t(box("wifi") === "unknown" && label("wifi") === "Not sure yet", "unknown box says 'Not sure yet'");
renderVerdict({ headline: "h", detail: "d", tone: "good", confidence: "high", blame: "none",
                evidence: [], remedy: null });
t(box("pc") === "unknown" && box("isp") === "unknown",
  "a verdict without per-box data never marks a box as fine");
renderVerdict(null, { hop1: { ms: 4 }, hop4: { ms: 48 } });
t(box("wifi") === "unknown" && label("wifi") === "Checking…", "no verdict yet -> boxes say 'Checking…'");

// ===================================================================
console.log("\n=== DEVICES: Block only when the router can really block ===\n");
eval([grab("loadInitialDevices"), grab("renderLiveRate"), grab("renderRatePending"),
      grab("renderDeviceLink"), grab("handleDevicesClick"),
      grab("deviceRateTotal"), grab("sortDevices")].join("\n"));
globalThis.ngDeviceSort = "smart";
const devs = [
  { name: "This PC", ip: "192.168.1.5", mac: "AA", is_self: true, is_online: true },
  { name: "Router", ip: "192.168.1.1", mac: "BB", is_gateway: true, is_online: true },
  { name: "Ali's Phone", ip: "192.168.1.9", mac: "CC:CC", is_online: true, is_tagged: true },
  { name: "Old TV", ip: "192.168.1.7", mac: "DD:DD", is_online: true, is_blocked: true },
];
async function renderDevicesWith(canBlock) {
  window.pywebview = { api: {
    get_router_capabilities: async () => ({ can_block: canBlock }),
    scan_devices: async () => devs,
  } };
  const c = document.getElementById("devices-container");
  c.innerHTML = "";
  await loadInitialDevices(false);
  return c.innerHTML;
}
(async () => {
  let h = await renderDevicesWith(false);
  t(!h.includes('data-act="block"'), "router cannot block -> no Block button is shown");
  t((h.match(/data-act="router-block"/g) || []).length === 1,
    "router cannot block -> an honest 'Block on router page' link instead (phone only)");
  t(!h.includes('data-act="router-block" data-ip="192.168.1.5"') &&
    !h.includes('data-act="router-block" data-ip="192.168.1.1"'),
    "this PC and the router never get a block control");
  t(h.includes('data-act="unblock"'), "a blocked device can always be allowed back");
  t(h.includes("Ali&#039;s Phone"), "names with apostrophes are escaped safely");
  t(elements["devices-count-badge"].innerText === "4 online", "online count is real",
    elements["devices-count-badge"].innerText);
  h = await renderDevicesWith(true);
  t((h.match(/data-act="block"/g) || []).length === 1, "router can block -> exactly one real Block button (the phone)");
  t(!h.includes('data-act="router-block"'), "router can block -> no fallback link");
  delete window.pywebview;
  finish();
})();

function finish() {
  console.log("\n" + (ok ? "ALL UI CHECKS PASSED" : "SOME CHECKS FAILED"));
  process.exit(ok ? 0 : 1);
}
