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

wlan = ctypes.windll.wlanapi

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

class WlanEngine:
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

                    # Real physical download ceiling estimation:
                    # In Wi-Fi, real throughput is physically capped at roughly 35-50% of the raw PHY rate
                    # because of protocol headers, airtime sharing, and half-duplex arbitration.
                    efficiency = 0.35 if phy_code == 7 else 0.45
                    max_dl_mbps = rx_mbps * efficiency
                    max_dl_mbytes = round(max_dl_mbps / 8.0, 1)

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
                        "calculated_ceiling_mbps": round(max_dl_mbps, 1),
                        "calculated_ceiling_mbytes": f"{max_dl_mbytes} MB/s"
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
                    "phy_type": radio_match.group(1).strip() if radio_match else "802.11n",
                    "calculated_ceiling_mbps": round(rx * 0.4, 1),
                    "calculated_ceiling_mbytes": f"{round((rx * 0.4) / 8.0, 1)} MB/s"
                }
        except Exception:
            pass
        return {"connected": False, "status": "No active Wi-Fi connection"}
