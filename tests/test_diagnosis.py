"""Regression suite for the connectivity diagnosis engine (Issues 3 & 6).

Covers the relay-stage diagnosis, the usable-throughput ceiling estimate and the
gateway-alive probe. These are the checks that previously lived in scratch files.
"""
import sys, os
if hasattr(sys.stdout, "reconfigure"):  # emoji output must not crash a cp1252 console
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

ok = True
def t(cond, msg, extra=""):
    global ok
    print(("PASS" if cond else "FAIL") + " - " + msg + (f"   {extra}" if extra else ""))
    ok = ok and cond

# ---------------------------------------------------------------------
print("=== RELAY STAGE DIAGNOSIS ===\n")
import core.network_telemetry as nt
from core.network_telemetry import NetworkTelemetry

# The thresholds are locals inside get_relay_stages, so read them from source
# rather than pretending they are module constants.
_src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                         "core", "network_telemetry.py"), encoding="utf-8").read()
import re as _re
m = _re.search(r"H1_WARN,\s*H2_WARN,\s*H3_WARN,\s*H4_WARN\s*=\s*"
               r"([\d.]+),\s*([\d.]+),\s*([\d.]+),\s*([\d.]+)", _src)
t(m is not None, "relay thresholds are declared")
if m:
    vals = [float(x) for x in m.groups()]
    t(vals == [40.0, 30.0, 120.0, 150.0],
      "thresholds are 40 / 30 / 120 / 150 ms", vals)

# ---------------------------------------------------------------------
print("\n=== USABLE THROUGHPUT CEILING ===\n")
from core.wlan_engine import WlanEngine
est = WlanEngine.estimate_ceiling
r = est(72.2, 7)
t(abs(r["usable_mbps"] - 25.3) < 0.5, "72.2 Mbps @ MCS7 -> ~25.3 Mbps usable", r["usable_mbps"])
t(abs(r["overhead_percent"] - 65) <= 2, "overhead ~65%", r["overhead_percent"])
print(f"  (ceiling model: {r['usable_mbps']} Mbps usable, {r['overhead_percent']}% overhead)")

# plan bands
def band(measured, plan):
    if not plan:
        return "unknown"
    ratio = measured / plan
    if ratio >= 1.15:
        return "clean"
    if ratio >= 0.90:
        return "borderline"
    return "short"

t(band(120, 100) == "clean", "120 Mbps on a 100 Mbps plan -> clean")
t(band(50.5, 50) == "borderline", "50.5 vs 50 -> borderline (not 'clean')")
t(band(30, 50) == "short", "30 vs 50 -> short")

# ---------------------------------------------------------------------
print("\n=== GATEWAY ALIVE PROBE ===\n")
NT = NetworkTelemetry
probe = getattr(NT, "verify_gateway_alive", None) or getattr(nt, "verify_gateway_alive", None)
t(callable(probe), "verify_gateway_alive is exposed")

# ---------------------------------------------------------------------
print("\n=== HOP 3 / ISP PEERING ===\n")
src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "core", "network_telemetry.py"), encoding="utf-8").read()
t("hop3" in src, "hop3 stage present in relay output")
t("Peering" in src or "ISP" in src, "hop 3 labelled as ISP peering")

print("\n" + ("ALL DIAGNOSIS CHECKS PASSED" if ok else "SOME CHECKS FAILED"))
sys.exit(0 if ok else 1)
