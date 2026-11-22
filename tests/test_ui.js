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
  let depth = 0, end = -1;
  for (let j = js.indexOf("{", start); j < js.length; j++) {
    if (js[j] === "{") depth++;
    else if (js[j] === "}") { depth--; if (depth === 0) { end = j + 1; break; } }
  }
  return js.slice(start, end);
}

const elements = {};
global.document = {
  getElementById(id) {
    if (!elements[id]) {
      elements[id] = { id, innerHTML: "", innerText: "", className: "",
                       disabled: false, value: "", classList: { add() {}, remove() {} } };
    }
    return elements[id];
  },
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
t(e3.includes("ISP Report"), "points the user at the ISP report button");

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
t(js.includes("fell_back"), "kick flow keeps the honest fallback path");

console.log("\n" + (ok ? "ALL UI CHECKS PASSED" : "SOME CHECKS FAILED"));
process.exit(ok ? 0 : 1);
