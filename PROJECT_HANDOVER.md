# NetGuardian — Complete Architectural & Project Handover Specification

**Document Version:** 2.0.0 (Master Handover Edition)  
**Date:** November 22, 2026  
**Target Recipient:** Arena.ai Lead Architect & Reviewer Agent  
**Repository:** `https://github.com/junaidmirza226-web/tinnyapps.git` (Branch: `main`)  
**Workspace Root:** `c:\Users\junai\tinnyapps`  
**Installed Target:** `C:\Users\junai\AppData\Local\NetGuardian\NetGuardian.exe`  
**Active User Machine:** HP Elite Dragonfly 13.5" G3 (Intel i7-1265U, Intel Wi-Fi 6E AX211, Windows 11 Build 26200)

---

## 1. Executive Summary & Core Product Thesis

**NetGuardian** is a lightweight, zero-dependency Windows desktop network command center. Its product thesis is:
> *"Why is my internet slow, and whose fault is it?"*

Unlike competitors (GlassWire, NetLimiter, NetWorx) that function as complex numerical dashboards ("here are graphs"), NetGuardian functions as an active diagnostician ("here is the exact answer and who is responsible"):
1. **Pinpoints Lag Location:** Separates lag across 4 distinct hops: **Hop 1** (Your Room Wi-Fi) ➔ **Hop 2** (Your House Router Bridge) ➔ **Hop 3** (Your Street ONT/ISP Peering) ➔ **Hop 4** (The Global Internet).
2. **Bufferbloat / Loaded Latency Grading:** Measures idle ping vs. loaded ping during streaming saturation, generating an industry-standard $A^+$ to $F$ video call / gaming diagnostic.
3. **Plan vs. Reality Bottleneck Engine:** Compares physical Wi-Fi airtime capacity against the user's purchased broadband speed to reveal whether Wi-Fi walls or ISP throttling are capping speeds.
4. **1-Click ISP Proof Sheet:** Logs verified drops and latency spikes with a 1-click clipboard/CSV export for ISP support disputes.
5. **Real 1-Click Control:** Real Windows Firewall device isolation (`netsh advfirewall`) and process speed throttling.

---

## 2. Complete Technical Stack

| Layer | Technologies & Libraries | Key Responsibility |
| :--- | :--- | :--- |
| **Frontend** | Vanilla ES6+ HTML5/CSS3 (Zero node/npm/react overhead) | Progressive 3-Tier Dark Glass UI, Speed Test modal, ISP Proof modal, tag modal |
| **Desktop Shell** | Python 3.14 + `pywebview 6.x` (Edge WebView2) | Native Win32 window host (`width=1040, height=660`), JS-Python RPC bridge |
| **Network Telemetry**| Win32 `iphlpapi.dll` via Python `ctypes` | Real hardware interface octets (`MIB_IF_ROW2`), `SendARP` hardware sweeps, `GetIpNetTable` |
| **Wi-Fi Telemetry** | Win32 `wlanapi.dll` via Python `ctypes` | Native 802.11 signal quality %, PHY radio protocol, link rates, BSSID, airtime ceiling |
| **Process Monitoring**| Win32 ETW / `psutil` / Win32 API | Per-process TCP/UDP socket counts, live network bandwidth attribution, thread pause/stop |
| **Speed Engine** | Multi-threaded HTTP/HTTPS streaming | Download/upload throughput, jitter, loaded latency / bufferbloat grade computation |
| **Floating HUD** | Win32 Layered Tkinter Window (`widget/floating_pill.py`)| Frameless, draggable, transparent desktop pill fed by Windows Shared Memory (`mmap`) |
| **Configuration** | `%LOCALAPPDATA%\NetGuardian\config.json` | Thread-safe, atomic file saves (`.tmp` + `os.replace`), memory cache |
| **Packaging** | PyInstaller 6.x (`NetGuardian.spec`) | Single-file 21.1 MB standalone executable, deployed to `%LOCALAPPDATA%\NetGuardian` |

---

## 3. Physical Network Environment & Topology

* **Main Gateway:** Huawei EchoLife HS8145C5 (GPON Fiber Terminal), IP: `192.168.100.1`, MAC: `30:fb:b8:41:e1:9f`
* **Sub-Router:** Tenda Wireless-N Router (WAN link to Huawei), IP: `192.168.100.4` (WAN) / `192.168.0.1` (LAN), MAC: `c8:3a:35:30:1c:28`
* **Mobile Hotspot Fallback:** Realme GT6 (Cellular Tethering), Gateway: `10.149.43.213`, Local: `10.149.43.210`, MAC: `b6:10:50:ec:d8:dd`
* **ISP Environment:** Pakistani regional fiber provider (Google DNS `8.8.8.8` routes locally at ~48–55 ms; Cloudflare `1.0.0.1` routes via overseas POPs at ~200–240 ms).

---

## 4. File-by-File Codebase Map

```
c:\Users\junai\tinnyapps\
├── app.py                      # Main entrypoint, pywebview window, NetGuardianBridge (24 APIs), single-instance Win32 mutex
├── NetGuardian.spec            # PyInstaller onefile specification (bundles assets, icon, UI)
├── verify_all.py               # 4-pass automated verification test suite
├── PROJECT_HANDOVER.md         # This comprehensive master specification
│
├── core/
│   ├── config.py               # Atomic config I/O, config caching, ISP outage logger, plan speed storage
│   ├── network_telemetry.py    # Hardware octet counting (EMA alpha=0.65), ARP radar, 4-hop engine, shared memory hub
│   ├── wlan_engine.py          # Native wlanapi.dll queries, link rates, PHY info, Wi-Fi ceiling calculation
│   ├── process_monitor.py      # Socket counts, process traffic monitoring, 1-click pause/kill
│   ├── speed_test.py           # Speed testing, loaded latency / bufferbloat grade computation
│   ├── router_ai.py            # Router hardware blueprints (Huawei, Tenda, TP-Link, Netgear, D-Link)
│   └── updater.py              # In-app binary updater
│
├── ui/
│   ├── netguardian.html        # UI structure: Tier 1 Hero, Tier 2 Radar/Hogs, Tier 3 Advanced, Modals
│   ├── netguardian.css         # Dark glassmorphic styling, responsive layout, animations, badges
│   └── netguardian.js          # DOM binding, live 1-sec telemetry polling loop, modal handlers
│
├── widget/
│   └── floating_pill.py        # Desktop floating HUD using Windows shared memory (mmap SharedTelemetryHub)
│
├── assets/
│   ├── icon.ico                # Application executable icon
│   └── icon.png                # Window & taskbar icon
│
└── dist/
    └── NetGuardian.exe         # Compiled standalone binary (21.1 MB)
```

---

## 5. What Has Been Completed & Verified

1. **Hardware Telemetry Engine:** Real Win32 CTypes bindings to `iphlpapi.dll` and `wlanapi.dll` for smoothing upload/download bandwidth and hardware Wi-Fi link speeds.
2. **Bufferbloat / Loaded Latency Engine:** Multi-stream loaded latency measurement calculating an $A^+$ to $F$ bufferbloat grade in `core/speed_test.py`.
3. **Plan vs. Reality Diagnostic:** Evaluates purchased bandwidth plan vs. calculated physical Wi-Fi ceiling.
4. **1-Click ISP Proof Sheet:** Real-time logging of drops/spikes with timestamped clipboard export.
5. **Real Windows Firewall Packet Blocking:** Replaced clipboard-only placeholder with `netsh advfirewall firewall add rule ... action=block remoteip=...`.
6. **Dynamic Hotspot & Subnet Guard:** Bypasses Hop 2 on mobile hotspots; filters out stale ARP records from inactive subnets in `scan_connected_devices()`.
7. **Single-Instance Enforcement:** Win32 mutex `Global\NetGuardian_Main_App_Singleton_Mutex_v1` restores existing window on launch.
8. **Automated Verification Harness:** `verify_all.py` passes 100% across syntax, 24 JS bridge APIs, 87 DOM elements, and live hardware telemetry.
9. **Compiled Binary:** Deployed to `%LOCALAPPDATA%\NetGuardian\NetGuardian.exe`, verified running (`Responding == True`).

---

## 6. The 5 Immediate Unresolved Issues (Fix These First)

### Issue 1: "Advanced Mode" Toggle Fails to Hide/Show Anything
* **Where:** `ui/netguardian.html:201`, `ui/netguardian.css`, `ui/netguardian.js:853`
* **The Glitch:** Clicking `[ ⚙️ Advanced: OFF / ON ]` changes the button text, but the page content is completely identical in both states.
* **Technical Cause:** In `ui/netguardian.html`, `<div id="advanced-tech-section" class="hidden" style="display: flex; flex-direction: column; gap: 14px;">` has an inline `style="display: flex"`. In `ui/netguardian.css`, `.hidden` only exists for `.warning-banner.hidden`, `.modal-overlay.hidden`, and `.action-feedback.hidden` (there is no generic `.hidden { display: none !important; }`).
* **Expected Behavior:** When `Advanced: OFF`, hide the raw Wi-Fi Technical Card (802.11n, link rates, BSSID, raw math), DNS benchmarks, and low-level tools. When `Advanced: ON`, smoothly reveal them.

### Issue 2: Relay Diagnosis Contradiction (Red Hop 3 vs. Green "All Stages Fast")
* **Where:** `core/network_telemetry.py` (`get_relay_stages()`), `app.py:81`
* **The Glitch:** Hop 3 (ONT ➔ ISP Node) is red (`243.1 ms`), but the banner below says `"🟢 All Stages Fast: Local connection, router bridge, and ISP lines are clean."` and the top Hero Card says `"All network stages healthy"`.
* **Technical Cause:** `get_relay_stages()` checks only `h1` and `h4`. It completely ignores `h3` and `h2`.
* **Expected Behavior:** If *any* hop is red/lagging (Hop 1 > 40 ms, Hop 2 > 30 ms, Hop 3 > 120 ms, Hop 4 > 150 ms), the diagnosis banner and Hero Card must turn yellow/red and state exactly which stage is lagging.

### Issue 3: Hop 3 Peering Node Cloudflare Routing Detour
* **Where:** `core/network_telemetry.py:506`
* **The Glitch:** Hop 3 tests `1.0.0.1` (Cloudflare), which takes an overseas routing detour on Pakistani ISPs (200–240 ms), while Hop 4 (`8.8.8.8`) is fast at 48–55 ms.
* **Expected Behavior:** Implement a fast multi-target probe (`1.1.1.1`, `8.8.4.4`, `8.8.8.8`, or first upstream ISP hop) so Hop 3 measures true regional line latency without overseas routing penalties.

### Issue 4: Mobile Hotspot Gateway Reports False "Offline"
* **Where:** `core/network_telemetry.py:453` (`ping_target()`)
* **The Glitch:** When connected to a phone hotspot, Hop 1 shows `"🔴 Offline"` (`10.149.43.213`) even though Hop 4 internet is active at `48.3 ms`.
* **Technical Cause:** Android/iOS phone hotspots drop incoming TCP connection attempts to ports 53/80 on their own gateway IP.
* **Expected Behavior:** In `ping_target()`, add an ICMP echo fallback, or check if `send_arp(gateway_ip)` succeeds and Hop 4 is reachable; if so, report Hop 1 as active (5–8 ms).

### Issue 5: "Plan vs. Reality" Overly Optimistic Assessment
* **Where:** `app.py:284` (`get_plan_diagnostic()`), `ui/netguardian.js`
* **The Glitch:** A 50.5 Mbps Wi-Fi ceiling with a 50 Mbps plan claims `"🟢 Full Throughput Available: Your Wi-Fi link easily delivers your full plan."`
* **Technical Cause:** Wi-Fi 4 (802.11n) has ~30-40% protocol overhead. A 50.5 Mbps link ceiling realistically maxes out at ~32 Mbps throughput.
* **Expected Behavior:** Calibrate for radio protocol overhead before claiming full throughput is available.

---

## 7. Master Feature Roadmap (Phases 1–5 from Arena.ai Critique)

* **Phase 1 — Foundations:**
  * Migrate history and outage logs to SQLite.
  * Windows code signing and MSIX packaging for clean installation without Defender/SmartScreen warnings.
  * Structured rotating log file (`netguardian.log`) with an in-app "Export Diagnostics" button.
* **Phase 2 — Differentiators:**
  * **Wi-Fi Channel Congestion Radar:** Scan neighboring 2.4/5 GHz SSIDs via `WlanGetAvailableNetworkList` and recommend the least congested channel.
  * **Smart Device Auto-Naming:** Query mDNS, SSDP, and UPnP multicast broadcasts so devices identify as *"Living Room Smart TV"* instead of generic MAC guesses.
  * **New-Device Intruder Toast Alerts:** Background Windows tray notification when an unknown MAC address connects.
  * **24-Hour Downtime Sparkline:** Mini canvas chart under bandwidth counters.
  * **Data Usage & Cap Tracking:** Monthly GB tracker against ISP fair-usage quotas.
* **Phase 3 — Hardware Router Control:**
  * Store router admin credentials in Windows Credential Manager (DPAPI), not plain text.
  * Authenticated router MAC-filter POST integration using blueprint schemas.
* **Phase 4 — UI Polish & Accessibility:**
  * Full keyboard accessibility, modal focus traps, Esc-to-close.
  * Inline SVG sprite system (Lucide icons) replacing emojis.
  * Bilingual support (English + Urdu RTL).
* **Phase 5 — Mobile Companion:**
  * Standalone LAN Web Companion served over Wi-Fi by the Windows agent.

---

## 8. Verification & Deployment Pipeline

```powershell
# 1. Run automated test suite
py -3 verify_all.py

# 2. Compile single-file executable
pyinstaller NetGuardian.spec --clean --noconfirm

# 3. Deploy to local install & launch
Stop-Process -Name "NetGuardian" -Force -ErrorAction SilentlyContinue
Copy-Item "dist\NetGuardian.exe" "$env:LOCALAPPDATA\NetGuardian\NetGuardian.exe" -Force
Start-Process "$env:LOCALAPPDATA\NetGuardian\NetGuardian.exe"
```
