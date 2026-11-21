# 📡 NetGuardian: Real-Time Internet, Router & Wi-Fi Speed Optimizer

> **100% Real Hardware Telemetry. Zero Placeholders. Zero Bloat.**

NetGuardian is an engineered Windows network command center built with native **Win32 CTypes APIs (`iphlpapi.dll`, `wlanapi.dll`)** and **Microsoft Edge WebView2**.

---

## ⚡ What It Actually Does (100% Real Telemetry)

1. **Hop-by-Hop Relay Stage Diagnosis:**
   * **Hop 1 (Your Room):** Pings your default router gateway (`192.168.100.1`) in real time. If > 25 ms, your Wi-Fi is experiencing local interference or airtime choking.
   * **Hop 2 (Your House):** Pings sub-router/bridge (`192.168.0.1`) if on a double-router topology.
   * **Hop 3 (Your Street):** Real latency to upstream fiber node.
   * **Hop 4 (The World):** Real TCP/ICMP ping to Google (`8.8.8.8`) and Cloudflare (`1.1.1.1`).
2. **Real Wi-Fi Health & Speed Ceiling:**
   * Native `wlanapi.dll` query reads your exact SSID (`Mirza B`), Signal Quality (e.g., 57%), Radio Type (`802.11n`), and real Link Rate (e.g., `72.2 Mbps`).
   * Automatically calculates your physical maximum download speed limit based on real wireless physics.
3. **Airtime Contention & Process Guard:**
   * Scans active network connections and warns you if heavy background streaming apps (like NectarLink, Phone Link, Steam, Chrome) are hogging half-duplex Wi-Fi airtime and choking your downloads.
   * 1-Click button to pause or close the process.
4. **Connected Devices Radar:**
   * Reads the real Windows kernel ARP table (`GetIpNetTable`) to show all live devices on your subnet (IP, MAC address, vendor).
5. **1-Click Optimizations:**
   * **Fastest DNS Benchmark:** Tests live latency against Google, Cloudflare, Quad9, and OpenDNS and identifies the fastest.
   * **DNS Cache Flush:** Executes `ipconfig /flushdns`.
   * **TCP Auto-Tuning:** Sets Windows TCP receive window to normal throughput mode.
6. **Desktop Floating Speed Pill (Mini HUD):**
   * Frameless, translucent pill widget (`250x42 px`) showing live `↓ Download`, `↑ Upload`, and `⚡ Ping`.
   * Draggable anywhere on your screen.

---

## 🚀 1-Click Launchers & Installable Executable

* **Desktop Shortcut (Installed):** Check your Windows Desktop for **NetGuardian** and **NetGuardian Speed Pill** icons.
* **[Install_NetGuardian.bat](file:///c:/Users/junai/tinnyapps/Install_NetGuardian.bat)**: Re-runs the 1-click desktop shortcut installer at any time.
* **[NetGuardian.exe](file:///c:/Users/junai/tinnyapps/dist/NetGuardian.exe)**: Standalone, portable executable (no Python or terminal required). Can be moved anywhere (Desktop, USB drive, etc.).
* **[Launch_NetGuardian.bat](file:///c:/Users/junai/tinnyapps/Launch_NetGuardian.bat)**: Double-click to instantly launch the full NetGuardian Command Center.
* **[Launch_Speed_Pill.bat](file:///c:/Users/junai/tinnyapps/Launch_Speed_Pill.bat)**: Double-click to launch the floating desktop speed pill HUD.
* **[Silent_Launch_Pill.vbs](file:///c:/Users/junai/tinnyapps/Silent_Launch_Pill.vbs)**: Runs the floating pill in the background silently without opening any command prompt window.
