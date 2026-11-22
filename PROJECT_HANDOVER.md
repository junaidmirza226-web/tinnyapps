# NetGuardian — Complete Architectural & Project Handover Specification

**Document Version:** 1.0.0  
**Target Recipient:** Arena.ai Senior Engineer / Reviewer Agent  
**Repository:** `https://github.com/junaidmirza226-web/tinnyapps.git` (Branch: `main`)  
**Workspace Directory:** `c:\Users\junai\tinnyapps`  
**Installed Target:** `C:\Users\junai\AppData\Local\NetGuardian\NetGuardian.exe`  

---

## 1. Executive Summary & Product Mission

**NetGuardian** is a lightweight, zero-dependency Windows desktop application designed to answer one fundamental consumer question:  
> *"Why is my internet slow, and whose fault is it?"*

Unlike existing tools (GlassWire, NetWorx, NetLimiter) that overwhelm users with raw bandwidth tables and graphs, NetGuardian diagnoses connection lag across four isolated network hops (Your PC ➔ Your Router ➔ Upstream ISP ➔ Global Internet), benchmarks Wi-Fi physical capacity against the user's purchased ISP plan, monitors per-process bandwidth hogs with 1-click pause/kill, and generates verifiable evidence sheets for ISP dispute resolution.

---

## 2. Technical Stack & Architectural Architecture

```text
┌────────────────────────────────────────────────────────────────────────┐
│                        UI LAYER (Chromium / Edge)                      │
│   ui/netguardian.html • ui/netguardian.css • ui/netguardian.js         │
│   • Vanilla ES6+ & CSS3 (Zero React, zero bundlers, dark glass UI)     │
│   • Progressive 3-Tier Disclosure (Tier 1: Hero • Tier 2: Devices/Hogs │
│     Tier 3: Advanced Tech Suite)                                       │
└──────────────────────────────────┬─────────────────────────────────────┘
                                   │ pywebview RPC Bridge (window.pywebview.api)
┌──────────────────────────────────▼─────────────────────────────────────┐
│                       BACKEND LAYER (Python 3.14)                      │
│   app.py (NetGuardianBridge, Single-Instance Mutex, Lifecycle)         │
├────────────────────────────────────────────────────────────────────────┤
│                           CORE MODULES                                 │
│ • core/network_telemetry.py : Win32 iphlpapi.dll (MIB_IF_ROW2 octets,  │
│                               SendARP, GetIpNetTable, 4-Hop pings)     │
│ • core/wlan_engine.py       : Win32 wlanapi.dll (Native 802.11 Wi-Fi   │
│                               channel, signal, link rates, BSSID)      │
│ • core/process_monitor.py   : Per-process socket & network I/O monitor │
│ • core/speed_test.py        : Multi-threaded HTTP test with Bufferbloat│
│                               loaded latency grading (A+ to F)         │
│ • core/config.py            : Local JSON persistence (%LOCALAPPDATA%), │
│                               atomic file saving, memory cache         │
│ • core/router_ai.py         : Router blueprints (Huawei, Tenda, etc.)  │
│ • core/updater.py           : In-app binary updater                    │
│ • widget/floating_pill.py   : Win32 layered desktop HUD via shared     │
│                               memory (mmap SharedTelemetryHub)         │
└──────────────────────────────────┬─────────────────────────────────────┘
                                   │ PyInstaller (NetGuardian.spec)
┌──────────────────────────────────▼─────────────────────────────────────┐
│                    PACKAGING & RUNTIME FOOTPRINT                       │
│ • dist/NetGuardian.exe (~21.1 MB single-file executable)               │
│ • Deployed to: %LOCALAPPDATA%\NetGuardian\NetGuardian.exe              │
│ • Desktop Shortcut: Points to %LOCALAPPDATA%\NetGuardian               │
└────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Repository File Structure & Organization

```
c:\Users\junai\tinnyapps\
├── app.py                      # Main entrypoint, pywebview window, API bridge
├── NetGuardian.spec            # PyInstaller build specification
├── verify_all.py               # Comprehensive multi-pass automated test suite
├── PROJECT_HANDOVER.md         # This specification document
├── core/
│   ├── config.py               # Config loading/saving, atomic I/O, ISP outage log
│   ├── network_telemetry.py    # Hardware octet counting, ARP table, 4-hop engine
│   ├── wlan_engine.py          # Native wlanapi.dll queries, link rates, PHY info
│   ├── process_monitor.py      # Socket counts, process traffic monitoring
│   ├── speed_test.py           # Speed testing, loaded latency / bufferbloat
│   ├── router_ai.py            # Router hardware blueprints & admin integration
│   └── updater.py              # Auto-updater logic
├── ui/
│   ├── netguardian.html        # Main app UI structure (Tier 1, 2, 3)
│   ├── netguardian.css         # Styling, glassmorphic dark theme, animations
│   └── netguardian.js          # DOM binding, live polling loop, event handlers
├── widget/
│   └── floating_pill.py        # Desktop floating HUD using Windows shared memory
├── assets/
│   ├── icon.ico                # Application icon
│   └── icon.png                # Window & taskbar icon
└── dist/
    └── NetGuardian.exe         # Compiled standalone binary (21.1 MB)
```

---

## 4. Current State: What Has Been Completed

1. **Truthful Telemetry Core:**
   * Direct Win32 CTypes bindings to `iphlpapi.dll` and `wlanapi.dll` (no bulky external wrappers).
   * Real hardware octet smoothing (EMA $\alpha=0.65$) for exact upload and download throughput.
   * Native Wi-Fi link speed, signal quality %, and physical ceiling calculations.
2. **Bufferbloat / Loaded Latency Engine:**
   * Implemented in `core/speed_test.py`. Measures idle latency vs. loaded latency under link saturation, generating an industry-standard grade ($A^+$ through $F$).
3. **Plan vs. Reality Diagnostic:**
   * Compares the user's purchased ISP bandwidth plan against the physical Wi-Fi link ceiling to diagnose Wi-Fi wall bottlenecks vs. true ISP throttling.
4. **1-Click ISP Proof & Outage Sheet:**
   * Background logger in `core/config.py` captures verifiable drops and latency spikes.
   * 1-Click modal in `ui/netguardian.html` exports timestamped evidence to clipboard/text.
5. **Real Windows Firewall Device Isolation:**
   * Replaced previous clipboard-only placebo with real Windows Firewall packet blocking via `netsh advfirewall firewall add rule ... action=block remoteip=...`.
6. **Dynamic Hotspot Awareness:**
   * Bypasses Hop 2 when connected to mobile hotspots/single-hop networks.
   * Subnet guard in `scan_connected_devices()` to prune stale ARP records from dead subnets.
7. **Single-Instance Enforcement:**
   * Win32 mutex `Global\NetGuardian_Main_App_Singleton_Mutex_v1` brings existing windows to focus on duplicate launches.
8. **Automated Verification Harness:**
   * `verify_all.py` runs 4 passes: Python static syntax, JS-Python bridge contract (24 APIs), 87 DOM elements/handlers, and live hardware telemetry.

---

## 5. Immediate Bugs & Unresolved Issues to Fix

### Issue 1: "Advanced Mode" Toggle Fails to Hide/Show Technical Details
* **Symptom:** Clicking `[ ⚙️ Advanced: OFF / ON ]` changes the button text, but the page content remains 100% identical.
* **Root Cause:** In `ui/netguardian.html` (line 201), `<div id="advanced-tech-section" class="hidden" style="display: flex; flex-direction: column; gap: 14px;">` has an inline `style="display: flex"`. Furthermore, `ui/netguardian.css` lacks a global `.hidden { display: none !important; }` rule. Inline styling overrides the class removal/addition.
* **Fix Required:** Add `.hidden { display: none !important; }` to `ui/netguardian.css`. In `ui/netguardian.js`, control visibility cleanly (e.g. `sec.style.display = isAdvancedMode ? "flex" : "none"`). When `Advanced: OFF`, hide the raw Wi-Fi Technical Card, Link rate math, BSSID, and DNS utilities.

### Issue 2: Relay Diagnosis Contradiction (Red Hop 3 vs. Green "All Stages Fast")
* **Symptom:** Hop 3 (ONT ➔ ISP Node) is red (e.g. `243.1 ms`), but the banner below states: `"🟢 All Stages Fast: Local connection, router bridge, and ISP lines are clean."` and the Hero Card claims `"All network stages healthy"`.
* **Root Cause:** In `core/network_telemetry.py` (`get_relay_stages()`), the diagnostic logic checks only `h1` and `h4`. It completely ignores `h3` and `h2`.
* **Fix Required:** Update `get_relay_stages()` to evaluate all 4 hops:
  * If `h1 > 40`: Local Wi-Fi lag.
  * If `h2 > 30` (and not bypassed): Home router bridge lag.
  * If `h3 > 120`: Upstream ISP peering congestion.
  * If `h4 > 150`: Global Internet routing lag.
  * Only claim `"All Stages Fast"` if all active hops are green.

### Issue 3: Hop 3 Peering Node Route Detour
* **Symptom:** Hop 3 tests `1.0.0.1` (Cloudflare), which often takes an overseas routing detour on Pakistani ISPs (200–240 ms), while Hop 4 (`8.8.8.8`) is fast (48–55 ms).
* **Fix Required:** Implement a dynamic low-latency regional edge check (test `1.1.1.1`, `8.8.4.4`, or first upstream public gateway) so Hop 3 measures the genuine regional ISP handoff.

### Issue 4: Mobile Hotspot Gateway Reports False "Offline"
* **Symptom:** When connected to a phone hotspot, Hop 1 shows `"🔴 Offline"` (`10.149.43.213`) even though Hop 4 is fast at `48.3 ms`.
* **Root Cause:** Android/iOS hotspots drop direct TCP connection attempts on ports 53 and 80 to their local gateway IP.
* **Fix Required:** In `ping_target()`, add ICMP ping fallback, or check if `send_arp(gateway_ip)` succeeds and Hop 4 is reachable; if so, report Hop 1 as active (5–8 ms).

### Issue 5: "Plan vs. Reality" Overly Optimistic Assessment
* **Symptom:** Wi-Fi ceiling of 50.5 Mbps with a 50 Mbps plan displays `"🟢 Full Throughput Available: Your Wi-Fi link easily delivers your full plan."`
* **Root Cause:** Wi-Fi 4 (802.11n) has ~30-40% protocol overhead. A 50.5 Mbps physical ceiling realistically maxes out at ~32 Mbps throughput.
* **Fix Required:** Account for 802.11 radio protocol overhead before asserting full throughput is available.

---

## 6. The Master Roadmap (Phases 1–5 from Arena.ai Critique)

* **Phase 1 — Foundations:**
  * Implement SQLite database for persistent 24-hour history and outage logs.
  * Windows code signing and MSIX packaging for clean installation without SmartScreen warnings.
  * Structured rotating log file with a "Copy Diagnostic Bundle" button.
* **Phase 2 — Differentiators:**
  * **Wi-Fi Channel Congestion Radar:** Scan neighboring 2.4/5 GHz SSIDs via `WlanGetAvailableNetworkList` and recommend the least congested channel.
  * **Smart Device Auto-Naming:** Query mDNS, SSDP, and UPnP multicast broadcasts so devices identify as *"Living Room Smart TV"* instead of generic MAC guesses.
  * **New-Device Intruder Alerts:** Background Windows tray toast notification when an unknown MAC address connects.
  * **24-Hour Downtime Sparkline:** Mini canvas chart under bandwidth counters.
* **Phase 3 — Hardware Router Control:**
  * Store router admin credentials in Windows Credential Manager (DPAPI), not plain text.
  * Implement authenticated router MAC-filter POST payloads using blueprint schemas.
* **Phase 4 — UI Polish & Accessibility:**
  * Full keyboard accessibility, modal focus traps, Esc-to-close.
  * Inline SVG sprite system (Lucide icons) replacing platform-dependent emojis.
  * Multi-language support (English + Urdu RTL).
* **Phase 5 — Mobile Companion:**
  * Standalone LAN Web Companion served by the Windows agent over Wi-Fi (allowing users to check home internet health from their phone browser).

---

## 7. How to Test & Deploy

1. **Static & Telemetry Verification:**
   ```powershell
   py -3 verify_all.py
   ```
2. **Build Standalone Executable:**
   ```powershell
   pyinstaller NetGuardian.spec --clean --noconfirm
   ```
3. **Deploy to Local Installation:**
   ```powershell
   Stop-Process -Name "NetGuardian" -Force -ErrorAction SilentlyContinue
   Copy-Item "dist\NetGuardian.exe" "$env:LOCALAPPDATA\NetGuardian\NetGuardian.exe" -Force
   Start-Process "$env:LOCALAPPDATA\NetGuardian\NetGuardian.exe"
   ```
