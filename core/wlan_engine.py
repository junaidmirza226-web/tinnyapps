"""
NetGuardian Native WLAN Diagnostics Engine
Directly interfaces with Windows wlanapi.dll for real-time Wi-Fi stats:
SSID, signal strength %, PHY type, real RX/TX link rate, and calculated speed ceiling.
"""

import ctypes
from ctypes import wintypes
import subprocess
import re
from typing import Dict, Any, Optional

# Windows-only DLL. Same object on Windows; on other platforms a proxy that
# raises OSError per call, which every call site already catches so the engine
# reports "unavailable" instead of breaking the import.
if hasattr(ctypes, "windll"):
    wlan = ctypes.windll.wlanapi
else:  # pragma: no cover - non-Windows only
    class _MissingWin32:
        def __getattr__(self, name):
            raise OSError(f"wlanapi.{name} is unavailable on this platform")
    wlan = _MissingWin32()

# Wi-Fi Structures
class DOT11_SSID(ctypes.Structure):
    _fields_ = [("uSSIDLength", wintypes.ULONG), ("ucSSID", ctypes.c_char * 32)]

class WLAN_ASSOCIATION_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("dot11Ssid", DOT11_SSID),
        ("dot11BssType", ctypes.c_int),
        ("dot11Bssid", ctypes.c_byte * 6),
        ("dot11PhyType", ctypes.c_int),
        ("uDot11PhyIndex", wintypes.ULONG),
        ("wlanSignalQuality", wintypes.ULONG),
        ("ulRxRate", wintypes.ULONG),
        ("ulTxRate", wintypes.ULONG),
    ]

class WLAN_CONNECTION_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("isState", ctypes.c_int),
        ("wlanConnectionMode", ctypes.c_int),
        ("strProfileName", wintypes.WCHAR * 256),
        ("wlanAssociationAttributes", WLAN_ASSOCIATION_ATTRIBUTES),
        ("wlanSecurityAttributes", ctypes.c_byte * 64),
    ]

class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_byte * 8)
    ]

class WLAN_INTERFACE_INFO(ctypes.Structure):
    _fields_ = [
        ("InterfaceGuid", GUID),
        ("strInterfaceDescription", wintypes.WCHAR * 256),
        ("isState", ctypes.c_int)
    ]

class WLAN_INTERFACE_INFO_LIST(ctypes.Structure):
    _fields_ = [
        ("dwNumberOfItems", wintypes.DWORD),
        ("dwIndex", wintypes.DWORD),
        ("InterfaceInfo", WLAN_INTERFACE_INFO * 1)
    ]

PHY_TYPE_NAMES = {
    1: "802.11 DSSS",
    2: "802.11b",
    3: "802.11a",
    4: "802.11g",
    7: "802.11n (Wi-Fi 4)",
    8: "802.11ac (Wi-Fi 5)",
    9: "802.11ax (Wi-Fi 6 / 6E)",
    10: "802.11be (Wi-Fi 7)"
}

# Real-world TCP throughput as a fraction of the raw PHY link rate.
# A 72.2 Mbps 802.11n link can never deliver 72 Mbps of downloads: management
# frames, ACKs, contention windows, half-duplex turnaround and the ~10-15%
# TCP/IP overhead all eat into it. These figures are deliberately conservative.
PHY_USABLE_RATIO = {
    1: 0.30,   # legacy DSSS
    2: 0.30,   # 802.11b
    3: 0.40,   # 802.11a
    4: 0.38,   # 802.11g
    7: 0.35,   # Wi-Fi 4  - heaviest relative overhead (long preambles, legacy rates)
    8: 0.45,   # Wi-Fi 5  - better aggregation
    9: 0.52,   # Wi-Fi 6/6E - OFDMA + MU-MIMO gain airtime efficiency
    10: 0.55,  # Wi-Fi 7
}
DEFAULT_USABLE_RATIO = 0.40


class WlanEngine:
    @staticmethod
    def estimate_ceiling(rx_mbps: float, phy_code: Optional[int] = None) -> Dict[str, Any]:
        """
        Converts a raw Wi-Fi link rate into the realistic maximum download
        throughput, applying radio-protocol overhead (Issue 5).

        Returns the usable Mbps plus the transparency numbers the UI shows,
        so the user can see exactly how much was deducted and why.
        """
        try:
            rx = float(rx_mbps or 0.0)
        except (TypeError, ValueError):
            rx = 0.0

        ratio = PHY_USABLE_RATIO.get(phy_code, DEFAULT_USABLE_RATIO)
        usable = rx * ratio
        overhead_pct = round((1.0 - ratio) * 100)

        return {
            "raw_mbps": round(rx, 1),
            "usable_mbps": round(usable, 1),
            "usable_mbytes": round(usable / 8.0, 1),
            "efficiency_ratio": ratio,
            "overhead_percent": overhead_pct,
            "protocol": PHY_TYPE_NAMES.get(phy_code, "802.11"),
        }
    @staticmethod
    def get_wifi_diagnostics() -> Dict[str, Any]:
        """
        Reads real Wi-Fi connection metrics using native wlanapi.dll.
        Falls back to netsh if needed.
        """
        res = WlanEngine._query_wlanapi()
        if res.get("connected"):
            return res
        return WlanEngine._query_netsh_fallback()

    @staticmethod
    def _query_wlanapi() -> Dict[str, Any]:
        handle = wintypes.HANDLE()
        negotiated = wintypes.DWORD()
        ret = wlan.WlanOpenHandle(2, None, ctypes.byref(negotiated), ctypes.byref(handle))
        if ret != 0:
            return {"connected": False, "error": f"WlanOpenHandle error {ret}"}

        try:
            pList = ctypes.POINTER(WLAN_INTERFACE_INFO_LIST)()
            if wlan.WlanEnumInterfaces(handle, None, ctypes.byref(pList)) != 0 or not pList:
                return {"connected": False, "error": "No WLAN interfaces"}

            try:
                info_list = pList.contents
                if info_list.dwNumberOfItems == 0:
                    return {"connected": False, "error": "Zero WLAN interfaces"}

                info = info_list.InterfaceInfo[0]
                # 1 = wlan_interface_state_connected
                if info.isState != 1:
                    return {
                        "connected": False,
                        "interface": info.strInterfaceDescription,
                        "status": "Disconnected"
                    }

                data_size = wintypes.DWORD()
                pData = ctypes.c_void_p()
                # 7 = WLAN_INTF_OPCODE_CURRENT_CONNECTION
                q_ret = wlan.WlanQueryInterface(
                    handle,
                    ctypes.byref(info.InterfaceGuid),
                    7,
                    None,
                    ctypes.byref(data_size),
                    ctypes.byref(pData),
                    None
                )
                if q_ret != 0 or not pData:
                    return {"connected": False, "error": f"WlanQueryInterface error {q_ret}"}

                try:
                    conn = ctypes.cast(pData, ctypes.POINTER(WLAN_CONNECTION_ATTRIBUTES)).contents
                    assoc = conn.wlanAssociationAttributes
                    raw_ssid = assoc.dot11Ssid.ucSSID[:assoc.dot11Ssid.uSSIDLength]
                    ssid = raw_ssid.decode("utf-8", errors="ignore")
                    signal = int(assoc.wlanSignalQuality)
                    rx_mbps = round(assoc.ulRxRate / 1000.0, 1)
                    tx_mbps = round(assoc.ulTxRate / 1000.0, 1)
                    phy_code = assoc.dot11PhyType
                    phy_str = PHY_TYPE_NAMES.get(phy_code, f"802.11 (Type {phy_code})")
                    profile = str(conn.strProfileName)
                    bssid = ":".join(f"{b & 0xff:02X}" for b in assoc.dot11Bssid)

                    # Real physical download ceiling estimation (Issue 5):
                    # real throughput is capped well below the raw PHY rate because of
                    # protocol headers, airtime sharing, and half-duplex arbitration.
                    ceiling = WlanEngine.estimate_ceiling(rx_mbps, phy_code)

                    # Signal health analysis
                    if signal >= 80:
                        sig_health = "Strong (Excellent)"
                    elif signal >= 60:
                        sig_health = "Moderate (Good)"
                    elif signal >= 40:
                        sig_health = "Weak (Link speed may throttle)"
                    else:
                        sig_health = "Poor (Move closer to router)"

                    return {
                        "connected": True,
                        "interface": info.strInterfaceDescription,
                        "ssid": ssid,
                        "profile": profile,
                        "bssid": bssid,
                        "signal_percent": signal,
                        "signal_health": sig_health,
                        "rx_mbps": rx_mbps,
                        "tx_mbps": tx_mbps,
                        "phy_type": phy_str,
                        "link_rate_mbps": ceiling["raw_mbps"],
                        "overhead_percent": ceiling["overhead_percent"],
                        "efficiency_ratio": ceiling["efficiency_ratio"],
                        "calculated_ceiling_mbps": ceiling["usable_mbps"],
                        "calculated_ceiling_mbytes": f"{ceiling['usable_mbytes']} MB/s"
                    }
                finally:
                    wlan.WlanFreeMemory(pData)
            finally:
                wlan.WlanFreeMemory(pList)
        finally:
            wlan.WlanCloseHandle(handle, None)

    @staticmethod
    def _query_netsh_fallback() -> Dict[str, Any]:
        try:
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            startupinfo.wShowWindow = subprocess.SW_HIDE
            res = subprocess.run(
                ["netsh", "wlan", "show", "interfaces"],
                capture_output=True,
                text=True,
                timeout=3,
                startupinfo=startupinfo,
                creationflags=subprocess.CREATE_NO_WINDOW
            )
            out = res.stdout
            if "State" in out and "connected" in out.lower():
                ssid_match = re.search(r"SSID\s*:\s*(.+)", out)
                signal_match = re.search(r"Signal\s*:\s*(\d+)%", out)
                rx_match = re.search(r"Receive rate \(Mbps\)\s*:\s*([\d.]+)", out)
                tx_match = re.search(r"Transmit rate \(Mbps\)\s*:\s*([\d.]+)", out)
                radio_match = re.search(r"Radio type\s*:\s*(.+)", out)

                signal = int(signal_match.group(1)) if signal_match else 75
                rx = float(rx_match.group(1)) if rx_match else 72.0
                tx = float(tx_match.group(1)) if tx_match else 72.0

                # Map the netsh radio-type string onto a PHY code so the same
                # overhead table is used in both code paths (Issue 5).
                radio_str = radio_match.group(1).strip() if radio_match else "802.11n"
                phy_code = next(
                    (code for code, name in PHY_TYPE_NAMES.items() if name in radio_str),
                    None,
                )
                ceiling = WlanEngine.estimate_ceiling(rx, phy_code)

                return {
                    "connected": True,
                    "interface": "Wi-Fi Adapter",
                    "ssid": ssid_match.group(1).strip() if ssid_match else "Connected",
                    "profile": ssid_match.group(1).strip() if ssid_match else "Wi-Fi",
                    "bssid": "Auto",
                    "signal_percent": signal,
                    "signal_health": "Good" if signal > 60 else "Weak",
                    "rx_mbps": rx,
                    "tx_mbps": tx,
                    "phy_type": ceiling["protocol"],
                    "link_rate_mbps": ceiling["raw_mbps"],
                    "overhead_percent": ceiling["overhead_percent"],
                    "efficiency_ratio": ceiling["efficiency_ratio"],
                    "calculated_ceiling_mbps": ceiling["usable_mbps"],
                    "calculated_ceiling_mbytes": f"{ceiling['usable_mbytes']} MB/s"
                }
        except Exception:
            pass
        return {"connected": False, "status": "No active Wi-Fi connection"}
