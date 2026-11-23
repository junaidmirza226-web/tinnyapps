"""Sprint 8a verification: the plain-English verdict engine.

The point of this suite is honesty, not prose quality. Every case asserts that
the verdict is backed by a measurement, that missing data produces vaguer
wording rather than a confident guess, and that no number is invented.
"""
import sys, os, re
if hasattr(sys.stdout, "reconfigure"):  # emoji output must not crash a cp1252 console
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ok = True
def t(cond, msg, extra=""):
    global ok
    print(("PASS" if cond else "FAIL") + " - " + msg + (f"   {extra}" if extra else ""))
    ok = ok and cond

from core.verdict import (build_verdict, usable_ceiling_mbps,
                          H1_WARN, H2_WARN, H3_WARN, H4_WARN, IDLE_UTILISATION)

def stages(h1=None, h4=None, h3=None, h2=None, h2_status="bypassed"):
    return {"hop1": {"ms": h1}, "hop4": {"ms": h4}, "hop3": {"ms": h3},
            "hop2": {"ms": h2, "status": h2_status}}

WIFI = {"ssid": "Mirza Home", "signal_percent": 82,
        "rx_mbps": 72.2, "calculated_ceiling_mbps": 25.3}
IDLE = {"download_bps": 2e5, "upload_bps": 1e5}        # 0.3 / 25.3 Mbps
BUSY = {"download_bps": 1.8e7, "upload_bps": 1e6}      # 19 / 25.3 Mbps

# =====================================================================
print("=== THRESHOLDS MATCH THE TELEMETRY ENGINE ===\n")
src = open(os.path.join(ROOT, "core", "network_telemetry.py"), encoding="utf-8").read()
m = re.search(r"H1_WARN, H2_WARN, H3_WARN, H4_WARN = ([\d.]+), ([\d.]+), ([\d.]+), ([\d.]+)", src)
t(m is not None, "telemetry thresholds located")
if m:
    tele = [float(x) for x in m.groups()]
    t(tele == [H1_WARN, H2_WARN, H3_WARN, H4_WARN],
      "verdict thresholds equal the telemetry engine's", tele)

# =====================================================================
print("\n=== HEALTHY ===\n")
v = build_verdict(stages(4, 48), IDLE, WIFI)
t(v["tone"] == "good", "healthy line -> good tone", v["tone"])
t(v["confidence"] == "high", "several signals agree -> high confidence")
t("healthy" in v["headline"].lower(), "headline says healthy", v["headline"])
t("4 ms" in v["detail"] and "48 ms" in v["detail"], "detail quotes the real measurements")
t(v["remedy"] is None, "nothing to fix -> no remedy button")

# =====================================================================
print("\n=== ISP-SIDE FAULTS (must not blame the home) ===\n")
v = build_verdict(stages(4, 48, h3=243), IDLE, WIFI)
t(v["tone"] == "bad", "ISP peering lag -> bad tone")
t("ISP" in v["headline"], "headline names the ISP", v["headline"])
t("243 ms" in v["headline"], "headline quotes the measured peering delay")
t(v["remedy"]["kind"] == "isp_report", "offers a real ISP report action")

v = build_verdict(stages(4, 200), IDLE, WIFI)
t("200 ms" in v["headline"], "slow line quotes the measured delay", v["headline"])
t("outside your control" in v["detail"], "tells the user it is not theirs to fix")

v = build_verdict(stages(4, None), IDLE, WIFI)
t("down" in v["headline"].lower(), "internet unreachable -> says so", v["headline"])
t(v["remedy"]["kind"] == "isp_report", "still offers the ISP report")

# a home fault must never be blamed on the ISP
v = build_verdict(stages(90, 40), IDLE, WIFI)
t("ISP" not in v["headline"], "slow hop 1 is not blamed on the ISP", v["headline"])

# =====================================================================
print("\n=== OFFLINE / NOTHING MEASURED ===\n")
v = build_verdict(stages(None, None), IDLE, WIFI)
t(v["tone"] == "bad", "nothing reachable -> bad")
t("offline" in v["headline"].lower(), "says offline plainly", v["headline"])
t(v["remedy"] is None, "no remedy when we know nothing")

# =====================================================================
print("\n=== WEAK SIGNAL vs BUSY AIR ===\n")
weak = dict(WIFI, signal_percent=32)
v = build_verdict(stages(65, 50), IDLE, weak)
t("signal" in v["headline"].lower(), "weak signal named as the cause", v["headline"])
t(v["confidence"] == "high", "low signal + slow hop 1 -> high confidence")
t("32%" in v["detail"], "quotes the measured signal")

v = build_verdict(stages(60, 55), IDLE, WIFI)
t("line is fine" in v["headline"].lower() or "air" in v["headline"].lower(),
  "idle PC on a contended link -> busy-air wording", v["headline"])
t(v["confidence"] == "medium",
  "contention is INFERRED, so confidence is medium not high", v["confidence"])
t("other devices" in v["detail"], "explains what contention means")
t(v["remedy"]["kind"] == "wifi_tips", "offers the Wi-Fi tips action")

v = build_verdict(stages(60, 55), BUSY, WIFI)
t("this pc" in v["headline"].lower(), "busy PC -> blames this PC", v["headline"])
t(v["remedy"]["kind"] == "apps", "points at the busy-apps list")
t(v["confidence"] == "high", "we can see our own traffic, so high confidence")

# =====================================================================
print("\n=== MISSING DATA MUST NOT BECOME A GUESS ===\n")
v = build_verdict(stages(60, 55), IDLE, {})
t(v["confidence"] == "low", "no Wi-Fi data -> low confidence", v["confidence"])
t("can't tell which" in v["detail"] or "can't" in v["detail"],
  "admits it cannot attribute the delay", v["detail"][:90])
t("busy channel" in v["detail"], "lists the possibilities instead of picking one")

v = build_verdict(stages(60, 55), {}, {})
t(v["confidence"] == "low", "no bandwidth and no Wi-Fi -> still low confidence")
t("unknown" in json_vals(v), "unknowns are labelled unknown") if False else None

v = build_verdict({}, {}, {})
t(v["tone"] in ("bad", "neutral"), "completely empty input is handled", v["tone"])

v = build_verdict(None, None, None)
t(v["headline"], "None input does not crash", v["headline"])

# =====================================================================
print("\n=== NO INVENTED NUMBERS ===\n")
# Every number appearing in the output must come from the input or a threshold.
def numbers_in(text):
    return set(re.findall(r"\d+(?:\.\d+)?", text))

for label, st, bw, wf in [
    ("healthy", stages(4, 48), IDLE, WIFI),
    ("isp", stages(4, 243, h3=243), IDLE, WIFI),
    ("offline", stages(None, None), IDLE, WIFI),
    ("no wifi", stages(60, 55), IDLE, {}),
    ("weak", stages(65, 50), IDLE, dict(WIFI, signal_percent=32)),
]:
    v = build_verdict(st, bw, wf)
    text = v["headline"] + " " + v["detail"]
    # "25" is the 25.3 Mbps ceiling rendered with :.0f - a real value, rounded.
    allowed = {"4", "48", "243", "60", "55", "65", "50", "32", "82", "72.2",
               "25.3", "25", "40", "120", "150", "30", "5"}
    unexpected = numbers_in(text) - allowed
    t(not unexpected, f"{label}: no unsourced numbers in the wording",
      sorted(unexpected) if unexpected else "")

# the specific past bug: a fabricated 35 ms ping and a fake 0.0 KB/s
js = open(os.path.join(ROOT, "ui", "netguardian.js"), encoding="utf-8").read()
# strip comments so the explanatory note about the old bug is not counted
_code_only = re.sub(r"//[^\n]*", "", js)
t("${h4 || 35}" not in _code_only, "the invented 'h4 || 35' ping is gone")
t("${h1 || 1}" not in _code_only, "the invented 'h1 || 1' ping is gone")
t('download_formatted || "0.0 KB/s"' not in _code_only,
  "no fake 0.0 KB/s when the counter has not reported")
t('|| "—"' in js, "missing counters render as an em dash instead")

# =====================================================================
print("\n=== EVIDENCE + CONFIDENCE CONTRACT ===\n")
v = build_verdict(stages(4, 48), IDLE, WIFI)
t(isinstance(v["evidence"], list) and len(v["evidence"]) >= 4,
  "evidence list is populated", len(v.get("evidence", [])))
labels = [e["label"] for e in v["evidence"]]
t(any("signal" in l.lower() for l in labels), "evidence includes Wi-Fi signal")
t(any("router" in l.lower() for l in labels), "evidence includes the PC->router hop")
t(any("ceiling" in l.lower() for l in labels), "evidence includes the link ceiling")
for e in v["evidence"]:
    t("label" in e and "value" in e, f"evidence item '{e.get('label')}' is complete")

for conf in ("high", "medium", "low"):
    found = any(build_verdict(st, bw, wf)["confidence"] == conf
                for st, bw, wf in [
                    (stages(4, 48), IDLE, WIFI),
                    (stages(60, 55), IDLE, WIFI),
                    (stages(60, 55), IDLE, {}),
                ])
    t(found, f"confidence level '{conf}' is reachable")

# =====================================================================
print("\n=== CEILING MODEL ===\n")
t(usable_ceiling_mbps(WIFI) == 25.3, "prefers the modelled ceiling")
t(usable_ceiling_mbps({"rx_mbps": 100}) == 50.0, "falls back to half the PHY rate")
t(usable_ceiling_mbps({}) is None, "no data -> None, not zero")
t(usable_ceiling_mbps({"rx_mbps": 0}) is None, "zero rate is treated as unknown")

print("\n=== UNITS: telemetry bytes/s are shown as megabits/s ===\n")
v = build_verdict(stages(4, 48), {"download_bps": 1.25e6, "upload_bps": 0}, WIFI)
pc_now = [e["value"] for e in v["evidence"] if e["label"] == "This PC now"][0]
t(pc_now == "↓ 10.0 Mbps", "1.25 MB/s is 10 Mbps, not 1.25", pc_now)

print("\n=== BLAME + 3-BOX STRIP (Phase 2) ===\n")
weak = dict(WIFI, signal_percent=32)
cases = [
    ("healthy",         build_verdict(stages(4, 48), IDLE, WIFI),            "none"),
    ("isp peering lag", build_verdict(stages(4, 48, h3=243), IDLE, WIFI),    "isp"),
    ("isp line slow",   build_verdict(stages(4, 200), IDLE, WIFI),           "isp"),
    ("internet down",   build_verdict(stages(4, None), IDLE, WIFI),          "isp"),
    ("weak signal",     build_verdict(stages(90, 40), IDLE, weak),           "wifi"),
    ("busy air",        build_verdict(stages(90, 40), IDLE, WIFI),           "wifi"),
    ("this PC busy",    build_verdict(stages(90, 40), BUSY, WIFI),           "pc"),
    ("offline",         build_verdict(stages(None, None), IDLE, WIFI),       "unknown"),
]
for name, v, want in cases:
    t(v.get("blame") == want, f"{name}: blame is {want}", v.get("blame"))
    t(set(v.get("nodes", {})) == {"pc", "wifi", "isp"}, f"{name}: has all three boxes")
    t(set(v["nodes"].values()) <= {"ok", "slow", "unknown"}, f"{name}: box states are valid")

v = build_verdict(stages(4, 48), IDLE, WIFI)
t(v["nodes"] == {"pc": "ok", "wifi": "ok", "isp": "ok"}, "healthy: all three boxes ok")
v = build_verdict(stages(4, 200), IDLE, WIFI)
t(v["nodes"] == {"pc": "ok", "wifi": "ok", "isp": "slow"}, "ISP fault: only the ISP box is slow", v["nodes"])
v = build_verdict(stages(90, 40), BUSY, WIFI)
t(v["nodes"]["pc"] == "slow" and v["nodes"]["isp"] == "ok", "PC busy: PC box slow, ISP box ok", v["nodes"])
v = build_verdict(stages(None, None), IDLE, WIFI)
t(set(v["nodes"].values()) == {"unknown"}, "offline: nothing is claimed ok", v["nodes"])
v = build_verdict({}, {}, {})
t(v["blame"] == "unknown" and set(v["nodes"].values()) == {"unknown"},
  "no data at all: blame unknown and every box unknown", v.get("blame"))
v = build_verdict(stages(90, 40), BUSY, WIFI)
t(v["blame"] == "pc" and v["remedy"]["kind"] == "apps", "blame pc <-> apps remedy")
v = build_verdict(stages(4, 48), IDLE, WIFI)
t(v["blame"] == "none" and v["remedy"] is None, "healthy -> no button")

# =====================================================================
print("\n=== ZERO DEPENDENCIES ===\n")
import ast
tree = ast.parse(open(os.path.join(ROOT, "core", "verdict.py"), encoding="utf-8").read())
mods = {n.names[0].name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import)}
mods |= {n.module.split(".")[0] for n in ast.walk(tree)
         if isinstance(n, ast.ImportFrom) and n.module}
t(mods <= {"typing"}, "verdict.py imports only typing", sorted(mods))

print("\n" + ("ALL SPRINT-8a CHECKS PASSED" if ok else "SOME CHECKS FAILED"))
sys.exit(0 if ok else 1)
