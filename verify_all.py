"""
NetGuardian Automated Multi-Pass Review & Verification Suite
Runs a 4-tier validation battery across syntax, interface contracts, DOM bindings, and runtime telemetry.
"""

import sys
if hasattr(sys.stdout, "reconfigure"):  # emoji output must not crash a cp1252 console
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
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
        "core/speed_test.py",
        "core/router_ai.py",
        "core/version.py",
        "core/app_traffic.py",
        "core/process_monitor.py",
        "core/device_discovery.py",
        "core/device_bandwidth.py",
        "core/device_meter.py",
        "core/secrets.py",
        "core/router_client.py",
        "core/history.py",
        "core/isp_report.py",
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
    # Static AST audit instead of instantiating the bridge: constructing it opens
    # Win32 adapters, which only exists on Windows. Reading the class definition
    # checks the exact same contract and runs anywhere.
    import ast
    with open(os.path.join(WORKSPACE, "app.py"), "r", encoding="utf-8") as f:
        tree = ast.parse(f.read())
    cls = next(n for n in tree.body
               if isinstance(n, ast.ClassDef) and n.name == "NetGuardianBridge")
    py_methods = {n.name for n in cls.body
                  if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                  and not n.name.startswith("_")}
    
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
    if os.name != "nt":
        print("  ⏭️  Skipped: needs real Windows adapters (wlanapi / iphlpapi).")
        return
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
    state = ProcessMonitor.meter_status()["state"]
    assert state in ("running", "needs_admin", "stopped", "error"), state
    print(f"  ✅ Per-app network meter: state={state}, {len(hogs)} apps with measured traffic "
          f"(no numbers are shown unless the meter is running).")
    telem._stop_event.set()

def test_sprint6_router_names():
    log_pass("5. Sprint 6: Router DHCP Names, Real AP Kick, Unblock")
    from core.router_client import (RouterClient, normalize_mac, clean_hostname,
                                    ADAPTER_STATUS, get_dhcp_name_map)
    from core.device_discovery import merge_router_names

    # -- MAC normalisation -------------------------------------------------
    assert normalize_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"
    assert normalize_mac("1a2b3c4d5e6f") == "1a:2b:3c:4d:5e:6f"
    assert normalize_mac("nonsense") == ""
    print("  ✅ MAC normalisation (colon, dash and compact forms)")

    # -- hostname hygiene: junk must never become a device name ------------
    assert clean_hostname("realme-GT-6") == "realme-GT-6"
    for junk in ("", "unnamed", "unknown", "*", "SSID-1", "LAN2",
                 "1a:2b:3c:4d:5e:6f", 'var DhcpList = [ "Phone', "<b>"):
        assert clean_hostname(junk, "1a:2b:3c:4d:5e:6f") == "", junk
    print("  ✅ Junk / interface / firmware-artifact hostnames rejected")

    # -- multi-format DHCP table parsing -----------------------------------
    pipe = ("HostName|IP|MAC\n"
            "realme-GT-6|192.168.100.23|1A-2B-3C-4D-5E-6F\n"
            "DESKTOP-JQ7|192.168.100.14|AA:BB:CC:11:22:33")
    got = {c["mac"]: c["name"] for c in RouterClient._parse_dhcp_table(pipe)}
    assert got.get("1a:2b:3c:4d:5e:6f") == "realme-GT-6", got
    assert got.get("aa:bb:cc:11:22:33") == "DESKTOP-JQ7", got

    html_doc = ("<tr><td>Galaxy-S24</td><td>192.168.100.31</td>"
                "<td>de:ad:be:ef:00:11</td></tr>")
    got = RouterClient._parse_dhcp_table(html_doc)
    assert got[0]["name"] == "Galaxy-S24" and got[0]["ip"] == "192.168.100.31", got

    js_arr = 'var L = [ "realme-GT-6,192.168.100.23,1a2b3c4d5e6f", "TV,192.168.100.40,AABBCC112233" ];'
    got = {c["mac"]: c["name"] for c in RouterClient._parse_dhcp_table(js_arr)}
    assert got.get("1a:2b:3c:4d:5e:6f") == "realme-GT-6", got
    assert got.get("aa:bb:cc:11:22:33") == "TV", got

    json_doc = ('[{"mac":"1a:2b:3c:4d:5e:6f","ip":"192.168.100.23","name":"realme-GT-6"},'
                '{"mac":"de:ad:be:ef:00:11","ip":"192.168.100.31","name":"Galaxy-S24"}]')
    got = {c["mac"]: c["name"] for c in RouterClient._parse_dhcp_table(json_doc)}
    assert got.get("1a:2b:3c:4d:5e:6f") == "realme-GT-6", got
    assert RouterClient._parse_dhcp_table("") == []
    print("  ✅ DHCP table parsed from pipe, HTML, JS-array and JSON firmware")

    # -- name merge precedence ---------------------------------------------
    identity = {"192.168.100.14": {"friendly_name": "desktop-jq7.local",
                                   "discovery": "mdns", "sources": ["mdns"],
                                   "mac": "aa:bb:cc:11:22:33"},
                "192.168.100.23": {"mac": "1a:2b:3c:4d:5e:6f", "sources": []}}
    name_map = {"by_mac": {
        "aa:bb:cc:11:22:33": {"mac": "aa:bb:cc:11:22:33",
                              "ip": "192.168.100.14", "name": "DESKTOP-JQ7"},
        "1a:2b:3c:4d:5e:6f": {"mac": "1a:2b:3c:4d:5e:6f",
                              "ip": "192.168.100.23", "name": "realme-GT-6"},
    }, "by_ip": {}}
    merged = merge_router_names(identity, name_map)
    assert merged["192.168.100.14"]["friendly_name"] == "desktop-jq7.local", "mDNS must win"
    assert merged["192.168.100.23"]["friendly_name"] == "realme-GT-6", "DHCP must name the phone"
    assert merged["192.168.100.23"]["discovery"] == "router_dhcp"
    assert merge_router_names(identity, {}) == identity
    print("  ✅ DHCP names fill gaps; a live mDNS name is never overwritten")

    # -- kick honesty: no credentials / bad MAC / unreachable --------------
    c = RouterClient("192.168.100.1", username="", password="")
    assert c.block_device("aa:bb:cc:dd:ee:ff")["error"] == "no_credentials"
    c2 = RouterClient("192.168.100.1", username="admin", password="x", vendor="huawei")
    assert c2.block_device("not-a-mac")["error"] == "no_mac"
    c3 = RouterClient("192.168.100.1", username="admin", password="x", vendor="uknown")
    assert c3.block_device("aa:bb:cc:dd:ee:ff")["error"] == "unsupported_vendor"
    # Phase 1: Huawei MAC-filter URLs 404 on a real HS8145C5 -> refuse, write nothing
    assert c2.block_device("aa:bb:cc:dd:ee:ff")["error"] == "unsupported_model"
    assert ADAPTER_STATUS["huawei"]["block"] is False
    print("  ✅ Kick refuses honestly instead of pretending to block")

    # -- ledger advertises DHCP support ------------------------------------
    for vendor in ("huawei", "tenda"):
        assert ADAPTER_STATUS[vendor]["dhcp_names"] is True
    # Huawei was probed on a real HS8145C5 in Sprint 9. Tenda reports live
    # per-client speeds (Sprint 10a) but its UNIT is unmeasured, so the adapter
    # still cannot be called verified.
    assert ADAPTER_STATUS["huawei"]["verified"] is True
    assert ADAPTER_STATUS["tenda"]["verified"] is False, \
        "Tenda must stay unverified until it is tested on real hardware"
    assert ADAPTER_STATUS["tenda"]["per_device_counters_verified"] is False, \
        "Tenda counters must not be called verified before the unit is measured"
    print("  ✅ Adapter ledger accurate (Huawei verified, Tenda not yet)")

    # -- DHCP cache degrades safely ---------------------------------------
    state = get_dhcp_name_map("192.168.100.1")["state"]
    assert state in ("idle", "fetching", "ok", "error"), state
    assert get_dhcp_name_map("")["by_mac"] == {}
    print(f"  ✅ DHCP name cache returns a valid state without credentials ({state})")


def test_sprint7_simple_mode_and_login():
    log_pass("6. Sprint 7: Router Login Modal + Simple Mode App Limit")
    import ast, re as _re

    root = WORKSPACE

    # -- PC app ranking: the busiest apps must come first -------------------
    # Phase 1: speeds come from Windows network events; run the real meter code.
    from core.app_traffic import AppTrafficMeter
    m = AppTrafficMeter()
    m._state = "running"
    m._prev_time = time.perf_counter() - 1.0
    m._names = {1: "Chrome", 2: "Steam", 3: "OneDrive", 4: "Idle"}
    m._totals = {1: [9_000_000, 0], 2: [2_000_000, 0], 3: [500_000, 0], 4: [0, 0]}
    ranked = m.top_apps(min_interval=0)
    assert [a["name"] for a in ranked] == ["Chrome", "Steam", "OneDrive"], ranked
    src = open(os.path.join(root, "core", "process_monitor.py"), encoding="utf-8").read()
    assert "NtSuspendProcess" not in src and "GetProcessIoCounters" not in src
    print("  ✅ Busiest apps rank first; idle apps are not listed; no app freezing, no disk-IO numbers")

    # -- Simple Mode limit -------------------------------------------------
    js = open(os.path.join(root, "ui", "netguardian.js"), encoding="utf-8").read()
    assert "const SIMPLE_MODE_APP_LIMIT = 3;" in js, "Simple Mode limit must be 3"
    assert _re.search(r"advanced\s*\?\s*apps\s*:\s*apps\.slice\(0,\s*"
                      r"SIMPLE_MODE_APP_LIMIT\)", js), "Advanced mode must show all"
    print("  ✅ Simple Mode = top 3 apps, Advanced Mode = every monitored app")

    # -- Router login modal ------------------------------------------------
    html = open(os.path.join(root, "ui", "netguardian.html"), encoding="utf-8").read()
    for el in ("router-login-modal", "rl-ip", "rl-username", "rl-password",
               "rl-vendor", "rl-status", "btn-router-login"):
        assert f'id="{el}"' in html, f"missing modal element #{el}"
    assert 'type="password"' in html, "password field must be masked"
    assert "Auto-detect" in html, "vendor selector must offer auto-detect"
    for fn in ("openRouterLoginModal", "closeRouterLoginModal",
               "handleSaveRouterLogin", "handleClearRouterLogin",
               "handleRouterBadgeClick"):
        assert _re.search(rf"(window\.{fn}\s*=|function\s+{fn}\()", js), fn
    print("  ✅ Router login modal: fields, handlers and header button present")

    # -- The save chain must test before claiming success ------------------
    seq = js[js.index("window.handleSaveRouterLogin"):]
    seq = seq[:seq.index("window.handleClearRouterLogin")]
    assert seq.index("save_router_credentials") < seq.index("test_router_login"), \
        "must save then test"
    assert seq.index("test_router_login") < seq.index("get_dhcp_client_names"), \
        "must prove the login before reading device names"
    assert "if (!test.ok)" in seq, "a failed login must not be reported as success"
    assert "passEl.value = cap.password" not in js, "never pre-fill the password"
    print("  ✅ Save -> test login -> refresh names; failures reported honestly")

    # -- Credentials stay encrypted ---------------------------------------
    cfg = open(os.path.join(root, "core", "config.py"), encoding="utf-8").read()
    assert "_secrets.protect(password)" in cfg
    assert '"no_dpapi"' in cfg
    print("  ✅ Password is still DPAPI-encrypted, never plaintext")

    # -- Bridge still matches the JS --------------------------------------
    tree = ast.parse(open(os.path.join(root, "app.py"), encoding="utf-8").read())
    cls = next(n for n in tree.body
               if isinstance(n, ast.ClassDef) and n.name == "NetGuardianBridge")
    methods = {n.name for n in cls.body if isinstance(n, ast.FunctionDef)}
    for m in ("save_router_credentials", "test_router_login", "clear_router_credentials",
              "get_router_capabilities", "get_dhcp_client_names"):
        assert m in methods, m
    print("  ✅ All router-credential bridge methods present")


def test_sprint8a_verdict():
    log_pass("7. Sprint 8a: Plain-English Verdict & Evidence")
    from core.verdict import build_verdict, usable_ceiling_mbps
    import re as _re

    def stages(h1=None, h4=None, h3=None, h2=None, status="bypassed"):
        return {"hop1": {"ms": h1}, "hop4": {"ms": h4}, "hop3": {"ms": h3},
                "hop2": {"ms": h2, "status": status}}

    wifi = {"ssid": "Home", "signal_percent": 82, "rx_mbps": 72.2,
            "calculated_ceiling_mbps": 25.3}
    idle = {"download_bps": 2e5, "upload_bps": 1e5}
    busy = {"download_bps": 1.8e7, "upload_bps": 1e6}

    v = build_verdict(stages(4, 48), idle, wifi)
    assert v["tone"] == "good" and v["confidence"] == "high", v
    assert "4 ms" in v["detail"] and "48 ms" in v["detail"], v["detail"]
    print("  ✅ Healthy line: plain sentence quoting the real measurements")

    v = build_verdict(stages(4, 48, 243), idle, wifi)
    assert "ISP" in v["headline"] and "243 ms" in v["headline"], v["headline"]
    assert v["remedy"]["kind"] == "isp_report"
    print("  ✅ ISP fault named, with a one-click ISP report")

    v = build_verdict(stages(60, 55), idle, wifi)
    assert v["confidence"] == "medium", "contention is inferred, never claimed as fact"
    assert v["remedy"]["kind"] == "wifi_tips"
    print("  ✅ Busy air (idle PC): medium confidence + a real action")

    v = build_verdict(stages(60, 55), busy, wifi)
    assert "this pc" in v["headline"].lower(), v["headline"]
    print("  ✅ Busy PC: the blame lands where the evidence is")

    v = build_verdict(stages(60, 55), idle, {})
    assert v["confidence"] == "low", "no Wi-Fi data must lower confidence"
    assert "can't" in v["detail"], v["detail"]
    print("  ✅ Missing data degrades the wording instead of inventing a cause")

    v = build_verdict(stages(None, None), idle, wifi)
    assert "offline" in v["headline"].lower()
    v = build_verdict(None, None, None)
    assert v["headline"], "None input must not raise"
    print("  ✅ Offline and empty input handled honestly")

    # every verdict carries its evidence
    v = build_verdict(stages(4, 48), idle, wifi)
    assert len(v["evidence"]) >= 4, v["evidence"]
    assert all("label" in e and "value" in e for e in v["evidence"])
    print(f"  ✅ Evidence attached to every verdict ({len(v['evidence'])} measurements)")

    assert usable_ceiling_mbps({}) is None, "unknown ceiling must be None, not 0"
    print("  ✅ Unknown values stay unknown")

    # the fabricated numbers from the previous UI are gone
    js = open(os.path.join(WORKSPACE, "ui", "netguardian.js"), encoding="utf-8").read()
    code_only = _re.sub(r"//[^\n]*", "", js)
    assert "${h4 || 35}" not in code_only, "invented ping must not return"
    assert "${h1 || 1}" not in code_only, "invented ping must not return"
    assert 'download_formatted || "0.0 KB/s"' not in code_only, "fake 0 KB/s must not return"
    print("  ✅ No fabricated ping or 0.0 KB/s fallbacks remain")


def test_sprint9_huawei_live():
    log_pass("8. Sprint 9: Huawei HS8145C5 Live Device Models & Link Rates")
    import base64 as _b64
    import urllib.parse as _up
    from core.router_client import (RouterClient, ADAPTER_STATUS,
                                    decode_huawei_escapes)

    BS = chr(92)  # a single backslash, kept out of the literals below

    # -- \xNN escapes must decode, or every model shows as realme\x2dGT6 ----
    assert decode_huawei_escapes("realme" + BS + "x2dGT6") == "realme-GT6"
    assert decode_huawei_escapes("TECNO" + BS + "x2dSPARK") == "TECNO-SPARK"
    assert decode_huawei_escapes(None) == ""
    assert decode_huawei_escapes("bad" + BS + "xZZ") == "bad" + BS + "xZZ"
    print("  OK hex-escaped hostnames decoded, malformed input survives")

    lan = ("new USERDevice('Wireless Terminal-realme" + BS + "x2dGT6',"
           "'192.168.100.23','1a:2b:3c:4d:5e:6f','1','0');"
           "new USERDevice('Wireless Terminal-POCO" + BS + "x2dC85',"
           "'192.168.100.31','de:ad:be:ef:00:11','1','0');")
    devs = RouterClient._parse_huawei_lan_devices(lan)
    names = {d["mac"]: d["name"] for d in devs}
    assert names.get("1a:2b:3c:4d:5e:6f") == "realme-GT6", names
    assert names.get("de:ad:be:ef:00:11") == "POCO-C85", names
    assert all(BS + "x" not in n for n in names.values())
    assert "Wireless Terminal-" not in str(devs)
    print("  OK authoritative model names extracted and firmware prefix stripped")

    assoc = ("new stAssociatedDevice('1','192.168.100.23','1a:2b:3c:4d:5e:6f',"
             "866.7,6.0,172800,-52);")
    rows = RouterClient._parse_huawei_associated(assoc)
    assert len(rows) == 1, rows
    assert rows[0]["rx_mbps"] == 866.7, rows[0]
    assert rows[0]["tx_mbps"] == 6.0, rows[0]
    assert rows[0]["rssi_dbm"] == -52.0, rows[0]
    assert rows[0]["rx_mbps"] != 1.0, "the row id must never become a rate"
    print("  OK live link rates + RSSI parsed, row-id bug guarded")

    sparse = RouterClient._parse_huawei_associated(
        "new stAssociatedDevice('9','192.168.100.9','aa:aa:aa:aa:aa:aa');")
    assert sparse[0]["rx_mbps"] is None and sparse[0]["rssi_dbm"] is None, sparse
    print("  OK missing values stay None, never 0")

    class Fake(RouterClient):
        def __init__(self):
            super().__init__("192.168.100.1", username="admin",
                             password="Secret123", vendor="huawei")
            self.seen = {}

        def _request(self, path, data=None, headers=None, method=None):
            if path == "/asp/GetRandCount.asp" and data is None:
                return 200, "tok42"
            if path == "/login.cgi":
                self.seen["form"] = _up.parse_qs(data.decode())
                self.seen["headers"] = headers or {}
                self._logged_in = True
                return 200, "<html>Frame</html>"
            if path == "/html/bbsp/common/GetLanUserDevInfo.asp":
                return 200, "new USERDevice('a','1.2.3.4','1a:2b:3c:4d:5e:6f')"
            return 404, ""

    f = Fake()
    res = f.login_huawei()
    assert res["ok"], res
    assert res.get("variant") == "login_cgi_base64", res
    assert f.seen["form"]["PassWord"][0] == _b64.b64encode(b"Secret123").decode()
    assert f.seen["form"]["x.X_HW_Token"][0] == "tok42"
    assert "body:Language:english:id=-1" in f.seen["headers"].get("Cookie", "")
    assert f.seen["headers"].get("Referer") == "http://192.168.100.1/"
    print("  OK login uses POST /login.cgi with base64 password + token")

    h = ADAPTER_STATUS["huawei"]
    assert h["verified"] is True, "Huawei verified on real hardware"
    assert h["per_device_link_rates"] is True
    assert h["per_device_counters"] is False, \
        "link rates are not byte counters - must stay honest"
    assert ADAPTER_STATUS["tenda"]["verified"] is False
    assert ADAPTER_STATUS["tenda"]["per_device_counters_verified"] is False, \
        "Tenda speed unit is unmeasured - the ledger must say so"
    print("  OK ledger: Huawei verified for names/rates, byte counters honestly False")

    js = open(os.path.join(WORKSPACE, "ui", "netguardian.js"), encoding="utf-8").read()
    assert "renderDeviceLink" in js, "link renderer missing"
    assert "Negotiated Wi-Fi link rate" in js, \
        "a link rate must be labelled as such, not as KB/s"
    print("  OK link rate labelled distinctly from byte throughput")


def test_sprint10a_tenda_speeds():
    log_pass("9. Sprint 10a: Tenda per-device speeds with a MEASURED unit")
    from core import rate_calibration as _rc

    # The central honesty rule: an unproven unit can never yield a number.
    assert _rc.to_bytes_per_second(512, None) is None
    assert _rc.to_bytes_per_second(512, 0) is None
    assert _rc.to_bytes_per_second(512, 1024) == 524288.0
    print("  OK a router figure only becomes bytes/s with a confirmed factor")

    cal = _rc.RateCalibration()
    for _ in range(4):
        cal.add_sample(512, 524288)
    verdict = cal.result()
    assert verdict["confirmed"] is True, verdict
    assert verdict["factor"] == 1024.0, verdict
    print("  OK the unit is measured from router figure vs real adapter octets")

    noisy = _rc.RateCalibration()
    for raw, measured in [(1000, 1_000_000), (1000, 1_024_000),
                          (1_000_000, 1_000_000), (500, 1_000_000), (500, 2_000_000)]:
        noisy.add_sample(raw, measured)
    assert noisy.result()["confirmed"] is False
    assert noisy.result()["factor"] is None
    print("  OK disagreeing samples confirm nothing (no averaged guess)")

    quiet = _rc.RateCalibration()
    assert quiet.add_sample(100, 0) is False
    assert quiet.add_sample(0, 900_000) is False
    assert quiet.add_sample(None, 900_000) is False
    assert len(quiet.samples) == 0
    print("  OK quiet/absent seconds never vote on the unit")

    from core.router_client import RouterClient as _RC
    # The Tenda reader must not claim byte counters before measurement.
    assert hasattr(_RC, "get_tenda_online_clients")
    src = open(os.path.join(WORKSPACE, "core", "router_client.py"),
               encoding="utf-8").read()
    assert "rate_unit" in src and "unconfirmed" in src
    assert '"/goform/getOnlineList"' in src, "must poll the endpoint that carries speeds"
    assert "deviceId" in src, "must read the AC10 field name"
    print("  OK Tenda reader polls /goform/getOnlineList and flags unconfirmed units")

    js = open(os.path.join(WORKSPACE, "ui", "netguardian.js"), encoding="utf-8").read()
    assert "renderRatePending" in js
    assert "↓ ? " in js, "an unconfirmed unit must render as '?', never a number"
    html = open(os.path.join(WORKSPACE, "ui", "netguardian.html"),
                encoding="utf-8").read()
    assert 'id="speed-check-status"' in html
    print("  OK UI shows '?' plus a one-time check, never a guessed figure")

    app_src = open(os.path.join(WORKSPACE, "app.py"), encoding="utf-8").read()
    for method in ("get_speed_check_status", "run_speed_check"):
        assert f"def {method}" in app_src, f"bridge method {method} missing"
    print("  OK bridge exposes the status and the check")

    # Huawei must be untouched by any of this.
    from core.router_client import ADAPTER_STATUS as _LEDGER
    assert _LEDGER["huawei"]["per_device_counters"] is False
    print("  OK Huawei still refuses to call a link rate a byte rate")


def main():
    print("\n" + "#"*60)
    print("   NETGUARDIAN MULTI-PASS VERIFICATION RUNNER")
    print("#"*60)
    test_syntax()
    test_interface_contract()
    test_dom_and_handlers()
    test_telemetry_live()
    test_sprint6_router_names()
    test_sprint7_simple_mode_and_login()
    test_sprint8a_verdict()
    test_sprint9_huawei_live()
    test_sprint10a_tenda_speeds()
    print("\n" + "#"*60)
    print("   🎉 ALL VERIFICATION PASSES COMPLETED WITH ZERO ERRORS!")
    print("#"*60 + "\n")

if __name__ == "__main__":
    main()
