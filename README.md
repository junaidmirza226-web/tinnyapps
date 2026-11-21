# 📡 NetGuardian: Real-Time Internet, Router & Wi-Fi Speed Command Center

> **100% Real Hardware Telemetry. Zero Placeholders. Zero Bloat.**
>
> 📖 **Full System Architecture & User Guide:** For an exhaustive breakdown of how every component works, user benefits, security protections, and architecture diagrams, see [SYSTEM_OVERVIEW.md](file:///c:/Users/junai/tinnyapps/SYSTEM_OVERVIEW.md).

NetGuardian is an engineered Windows network command center built with native **Win32 CTypes APIs (`iphlpapi.dll`, `wlanapi.dll`)** and **Microsoft Edge WebView2**.

---

## ⚡ Core Features (100% Real Hardware Telemetry)

1. **Hop-by-Hop Relay Stage Diagnosis:**
   * **Hop 1 (Your Room):** Pings your default router gateway (`192.168.100.1`) in real time. If > 25 ms, your Wi-Fi is experiencing local interference or airtime choking.
   * **Hop 2 (Your House):** Pings sub-router/bridge (`192.168.0.1`) if on a double-router topology.
   * **Hop 3 (Your Street):** Real latency to upstream fiber node.
   * **Hop 4 (The World):** Real TCP/ICMP ping to Google (`8.8.8.8`) and Cloudflare (`1.1.1.1`).

2. **Real Wi-Fi Health & Speed Ceiling:**
   * Native `wlanapi.dll` query reads your exact SSID (`Mirza B`), Signal Quality, Radio Type (`802.11n`), and real Link Rate (e.g., `72.2 Mbps`).
   * Automatically calculates your physical maximum download speed limit based on real wireless physics.

3. **Connected Devices Radar & 1-Click Device Kick (`[🚫 Block]`):**
   * Uses high-speed active 254-host kernel ARP sweep (`iphlpapi.SendARP`) to discover every device connected to your router.
   * **1-Click Device Kick Bridge:** Click `[🚫 Block]` next to any unknown phone, TV, or laptop $\rightarrow$ NetGuardian automatically copies its hardware address (MAC) to your clipboard and opens the In-App Router Console directly to the router's access control / block list.
   * 100% safe, legal, and clean of antivirus flags (no dangerous ARP spoofing).

4. **In-App Router Console (Never Leaves the App):**
   * Clicking "In-App Router Console" opens your router's setup portal directly inside a clean, dedicated NetGuardian window.
   * Bypasses `SAMEORIGIN` iframe blocks without launching external Chrome or Edge tabs.

5. **Swappable AI Router Adapter Engine (`core/router_ai.py`):**
   * Pre-configured for **Google Gemini 3.5 Flash-Lite** on the free tier.
   * 1-line swappable model configuration in the backend (`DEFAULT_AI_MODEL = "gemini-3.5-flash-lite"`) to easily upgrade to Gemini 3.8 Flash, Gemini 4 Hydrogen, or any other provider at any time with 0 UI changes.
   * Instant offline fallback with built-in blueprints for Huawei, TP-Link, Tenda, Netgear, and D-Link.

6. **Real-Time Internet Speed Test Modal:**
   * Direct edge-speed test powered by Cloudflare's global edge network (`speed.cloudflare.com`).
   * Live ping latency, download Mbps, upload Mbps, and bottleneck diagnosis comparing internet speed to Wi-Fi physical capacity.

7. **Airtime Contention & Process Guard:**
   * Pure Win32 socket monitor (`GetExtendedTcpTable`) that detects background bandwidth-hogging apps (NectarLink, Steam, Chrome) and provides a 1-click button to terminate them. Zero terminal popups.

8. **Desktop Floating Speed Pill (Mini HUD):**
   * Frameless, translucent pill widget (`250x42 px`) showing live `↓ Download`, `↑ Upload`, and `⚡ Ping`.
   * Synchronized via Windows `mmap` shared RAM with single-instance mutex protection.

---

## 🚀 1-Click Launchers & Installable Executable

* **Desktop Shortcut (Installed):** Check your Windows Desktop for **NetGuardian** and **NetGuardian Speed Pill** icons.
* **[Install_NetGuardian.bat](file:///c:/Users/junai/tinnyapps/Install_NetGuardian.bat)**: Re-runs the 1-click desktop shortcut installer at any time.
* **[NetGuardian.exe](file:///c:/Users/junai/tinnyapps/dist/NetGuardian.exe)**: Standalone, portable executable (no Python or terminal required). Can be moved anywhere (Desktop, USB drive, etc.).
* **[Launch_NetGuardian.bat](file:///c:/Users/junai/tinnyapps/Launch_NetGuardian.bat)**: Double-click to instantly launch the full NetGuardian Command Center.
* **[Launch_Speed_Pill.bat](file:///c:/Users/junai/tinnyapps/Launch_Speed_Pill.bat)**: Double-click to launch the floating desktop speed pill HUD.
* **[Silent_Launch_Pill.vbs](file:///c:/Users/junai/tinnyapps/Silent_Launch_Pill.vbs)**: Runs the floating pill in the background silently without opening any command prompt window.
