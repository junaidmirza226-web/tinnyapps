"""Regression suite for Sprint 5: bufferbloat grading, history windows,
24-hour sparkline data and the ISP proof report.
"""
import sys, os, time, tempfile
if hasattr(sys.stdout, "reconfigure"):  # emoji output must not crash a cp1252 console
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

ok = True
def t(cond, msg, extra=""):
    global ok
    print(("PASS" if cond else "FAIL") + " - " + msg + (f"   {extra}" if extra else ""))
    ok = ok and cond

# isolate the history DB for this run
os.environ["LOCALAPPDATA"] = tempfile.mkdtemp()
import core.history as H
H._store = None

# =====================================================================
print("=== BUFFERBLOAT GRADER (A+ .. F) ===\n")
from core.speed_test import SpeedTestEngine as S

for ms, want in [(0, "A+"), (5, "A+"), (6, "A"), (15, "A"), (16, "B"), (30, "B"),
                 (31, "C"), (60, "C"), (61, "D"), (150, "D"), (151, "F"), (999, "F")]:
    got, _ = S._grade_bufferbloat(ms)
    t(got == want, f"+{ms}ms -> {want}", f"got {got}")

for thr, grade, verdict in S.BUFFERBLOAT_BANDS:
    t(len(verdict) > 25, f"grade {grade} carries a plain-language explanation")

src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "core", "speed_test.py"), encoding="utf-8").read()
t("idle_ping + 12.0" not in src, "no fabricated loaded-ping fallback")
t('grade = "N/A"' in src, "unmeasured run reports N/A, not a fake letter")

# =====================================================================
print("\n=== HISTORY WINDOWS + OVERNIGHT CHECK ===\n")
h = H.get_history()
now = time.time()
for i in range(360):
    ts = now - i * 60
    in_gap = (now - 3 * 3600) <= ts <= (now - 2 * 3600)
    h.record_sample(hop1=4, hop4=None if in_gap else 45,
                    download_bps=5e5, device_count=10, now=ts)

rep = H.get_overnight_report(now)
t(rep["samples"] > 0, "overnight report has samples", rep["samples"])
t(rep["outages"] == 1, "1-hour gap collapses into 1 outage window", rep["outages"])
t(rep["outage_minutes"] > 30, "affected minutes counted", rep["outage_minutes"])
t(rep["avg_ping"] is not None, "average ping uses only non-null samples")
t(rep["label"] == "last 8 hours", "window labelled for the user")

clean = H.analyze_window(h.get_history_samples(24), now - 600, now - 300)
t(clean["outages"] == 0, "clean window reports 0 outages")
empty = H.analyze_window([], now - 600, now)
t(empty["samples"] == 0 and empty["available"] is False,
  "empty window is 'unavailable', never 'healthy'")
t("outage_minutes" in empty, "empty window returns all expected keys")

# =====================================================================
print("\n=== ISP PROOF REPORT ===\n")
from core.isp_report import (build_report_data, render_html, render_markdown,
                             _classify_stage)

c = _classify_stage(4.2, 2.1, 243.0, 48.0)
t("ISP NETWORK" in c["verdict"], "high peering -> ISP fault", c["verdict"])
t(c["home_problems"] == [], "no false home blame")
c = _classify_stage(80.0, 2.1, 20.0, 48.0)
t("HOME" in c["verdict"], "slow hop1 -> home fault", c["verdict"])
c = _classify_stage(80.0, 2.1, 243.0, 48.0)
t("MULTIPLE" in c["verdict"], "both bad -> multiple faults", c["verdict"])
c = _classify_stage(4.2, 2.1, 20.0, 48.0)
t("HEALTHY" in c["verdict"], "all good -> healthy", c["verdict"])
c = _classify_stage(None, None, None, None)
t("INSUFFICIENT DATA" in c["verdict"], "no measurements -> not claimed healthy")
t(c["tone"] == "unknown", "insufficient data uses a neutral tone")

ctx = {
    "relay_stages": {"hop1": {"ms": 4.2}, "hop2": {"ms": 2.1},
                     "hop3": {"ms": 243.0}, "hop4": {"ms": 48.0}},
    "wifi": {"ssid": "TestNet", "signal_percent": 82, "phy_type": "802.11n",
             "rx_mbps": 72.2, "calculated_ceiling_mbps": 25.3, "overhead_percent": 65},
    "router_info": {"model": "Huawei HS8145C5", "gateway_ip": "192.168.100.1"},
    "plan_mbps": 50, "device_count": 11,
}
data = build_report_data(ctx)
html_doc = render_html(data)
md_doc = render_markdown(data)

t(data["sample_count"] > 0, "report includes a real sample count", data["sample_count"])
t("FAULT LIKELY WITHIN ISP NETWORK" in html_doc, "HTML states the ISP verdict")
t("Hop 1" in html_doc and "Hop 4" in html_doc, "HTML lists all four hops")
t("p95" in html_doc, "HTML documents p95")
t("Customer" in html_doc and "ISP" in html_doc, "HTML assigns per-hop ownership")
t("outage window(s) across" in html_doc, "HTML reports measured outages")
t(data["generated_at_text"][:4].isdigit(), "report is timestamped", data["generated_at_text"])
t("# Internet Connectivity Report" in md_doc, "markdown title present")
t("| Stage | Latency | Owner |" in md_doc, "markdown table present")

d2 = build_report_data({}, now=now)
h2 = render_html(d2)
t("No history has been recorded yet" in h2 or d2["sample_count"] > 0,
  "missing data never presented as proof of health")

evil = dict(ctx)
evil["wifi"] = dict(ctx["wifi"])
evil["wifi"]["ssid"] = '<script>alert(1)</script>'
h3 = render_html(build_report_data(evil))
t("<script>alert(1)</script>" not in h3, "SSID is HTML-escaped")
t("&lt;script&gt;" in h3, "escaped form present")
t("<style>" in html_doc and "http://" not in html_doc.replace("http://www.w3.org", ""),
  "HTML is self-contained (prints offline)")

print("\n" + ("ALL SPRINT-5 CHECKS PASSED" if ok else "SOME CHECKS FAILED"))
sys.exit(0 if ok else 1)
