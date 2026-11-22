"""
NetGuardian Automated Multi-Pass Review & Verification Suite
Runs a 4-tier validation battery across syntax, interface contracts, DOM bindings, and runtime telemetry.
"""

import sys
import os
import re
import time
import subprocess
import traceback

WORKSPACE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, WORKSPACE)

def log_pass(title):
    print(f"\n{'='*60}\n🔎 [PASS] {title}\n{'='*60}")

def test_syntax():
    log_pass("1. Syntax & Static Compilation Check")
    # 1. Python compilation
    import py_compile
    py_files = [
        "app.py",
        "core/config.py",
        "core/network_telemetry.py",
        "core/device_discovery.py",
        "core/device_bandwidth.py",
        "core/secrets.py",
        "core/history.py",
        "core/router_client.py",
        "core/isp_report.py",
        "core/speed_test.py",
        "core/router_ai.py",
        "core/updater.py",
        "widget/floating_pill.py"
    ]
    for pf in py_files:
        full_path = os.path.join(WORKSPACE, pf)
        py_compile.compile(full_path, doraise=True)
        print(f"  ✅ Python Syntax OK: {pf}")

    # 2. JavaScript syntax check
    res = subprocess.run(["node", "--check", os.path.join(WORKSPACE, "ui", "netguardian.js")], capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"JavaScript Syntax Error:\n{res.stderr}")
    print("  ✅ JavaScript Syntax OK: ui/netguardian.js")

def test_interface_contract():
    log_pass("2. Interface Contract (JS <-> Python Bridge)")
    import app
    bridge = app.NetGuardianBridge()
    py_methods = {m for m in dir(bridge) if not m.startswith("_") and callable(getattr(bridge, m))}
    
    with open(os.path.join(WORKSPACE, "ui", "netguardian.js"), "r", encoding="utf-8") as f:
        js_code = f.read()
    js_calls = set(re.findall(r"pywebview\.api\.([a-zA-Z0-9_]+)", js_code))
    
    missing = js_calls - py_methods
    if missing:
        raise RuntimeError(f"Bridge contract broken! Methods called in JS but missing in Python: {missing}")
    print(f"  ✅ All {len(js_calls)} JS API calls mapped 1:1 to Python NetGuardianBridge methods.")

def test_dom_and_handlers():
    log_pass("3. DOM & Event Handler Integrity")
    with open(os.path.join(WORKSPACE, "ui", "netguardian.html"), "r", encoding="utf-8") as f:
        html = f.read()
    with open(os.path.join(WORKSPACE, "ui", "netguardian.js"), "r", encoding="utf-8") as f:
        js = f.read()

    js_ids = set(re.findall(r'document\.getElementById\(["\']([^"\']+)["\']\)', js))
    html_ids = set(re.findall(r'id=["\']([^"\']+)["\']', html))
    missing_ids = js_ids - html_ids
    if missing_ids:
        raise RuntimeError(f"DOM IDs referenced in JS but missing in HTML: {missing_ids}")
    print(f"  ✅ All {len(js_ids)} DOM element IDs verified in HTML.")

    onclicks = set(re.findall(r'onclick=["\']([a-zA-Z0-9_]+)\(', html))
    for fn in onclicks:
        pattern = rf"(function\s+{fn}|window\.{fn}\s*=|{fn}\s*=\s*function|{fn}\s*=\s*async)"
        if not re.search(pattern, js):
            raise RuntimeError(f"HTML onclick handler '{fn}' not found in JS!")
    print(f"  ✅ All {len(onclicks)} inline onclick handlers verified in JS.")

def test_telemetry_live():
    log_pass("4. Live Hardware Telemetry & Subnet Radar")
    from core.network_telemetry import NetworkTelemetry
    telem = NetworkTelemetry()
    bw = telem.poll_bandwidth()
    print(f"  ✅ Bandwidth Engine Live: {bw['download_formatted']} down, {bw['upload_formatted']} up (Adapter: {bw['adapter']})")
    stages = telem.get_relay_stages()
    print(f"  ✅ Relay Engine Live: Hop 1 ({stages['hop1']['target']}) = {stages['hop1']['ms']} ms | Status: {stages['overall_status']}")
    devs = telem.scan_connected_devices()
    print(f"  ✅ ARP Radar Live: {len(devs)} active network devices detected.")
    from core.process_monitor import ProcessMonitor
    hogs = ProcessMonitor.get_top_bandwidth_apps()
    print(f"  ✅ Process Bandwidth Engine Live: {len(hogs)} top network apps monitored.")
    telem._stop_event.set()

def main():
    print("\n" + "#"*60)
    print("   NETGUARDIAN MULTI-PASS VERIFICATION RUNNER")
    print("#"*60)
    test_syntax()
    test_interface_contract()
    test_dom_and_handlers()
    test_telemetry_live()
    print("\n" + "#"*60)
    print("   🎉 ALL VERIFICATION PASSES COMPLETED WITH ZERO ERRORS!")
    print("#"*60 + "\n")

if __name__ == "__main__":
    main()
