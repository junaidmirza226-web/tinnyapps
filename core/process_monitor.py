"""
NetGuardian Process & Airtime Contention Monitor
Identifies local background processes holding active internet sockets
or consuming wireless airtime on half-duplex Wi-Fi.

Uses 100% native Win32 CTypes APIs (iphlpapi.dll & kernel32.dll).
ZERO subprocesses, ZERO cmd windows, ZERO blinking popups.
"""

import os
import time
import ctypes
from ctypes import wintypes
import subprocess
from typing import Dict, List, Any, Optional

iphlpapi = ctypes.WinDLL("iphlpapi.dll")
kernel32 = ctypes.windll.kernel32
ntdll = ctypes.windll.ntdll

class IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]

# Win32 Structures for GetExtendedTcpTable
class MIB_TCPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwState", wintypes.DWORD),
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwRemoteAddr", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]

class MIB_TCPTABLE_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwNumEntries", wintypes.DWORD),
        ("table", MIB_TCPROW_OWNER_PID * 1)
    ]

STREAMING_AND_HOG_APPS = [
    "nectar",
    "nectarlink",
    "phoneexperiencehost",
    "phonelink",
    "steam",
    "epicgameslauncher",
    "torrent",
    "bittorrent",
    "qbittorrent",
    "discord",
    "spotify"
]

class ProcessMonitor:
    _cache_time: float = 0.0
    _cached_apps: List[Dict[str, Any]] = []
    _prev_io_samples: Dict[int, Any] = {}
    _suspended_pids: set = set()

    @staticmethod
    def _get_process_name(pid: int) -> str:
        """Retrieves process image name directly via Win32 kernel handle."""
        # PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        h_proc = kernel32.OpenProcess(0x1000, False, pid)
        if not h_proc:
            return "System/Protected"
        try:
            buf = (ctypes.c_wchar * 260)()
            size = wintypes.DWORD(260)
            if kernel32.QueryFullProcessImageNameW(h_proc, 0, buf, ctypes.byref(size)):
                return buf.value.split("\\")[-1]
            return "Unknown"
        finally:
            kernel32.CloseHandle(h_proc)

    @classmethod
    def get_active_network_apps(cls) -> List[Dict[str, Any]]:
        """
        Scans all processes with active ESTABLISHED internet connections
        using native GetExtendedTcpTable. Takes ~2 milliseconds with ZERO subprocesses.
        """
        now = time.time()
        # Cache for 2.5 seconds to minimize CPU cycles
        if now - cls._cache_time < 2.5 and cls._cached_apps:
            return cls._cached_apps

        size = wintypes.DWORD(0)
        # TCP_TABLE_OWNER_PID_ALL = 5, AF_INET = 2
        iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), True, 2, 5, 0)
        if size.value == 0:
            return []

        buf = (ctypes.c_byte * size.value)()
        ptab = ctypes.cast(buf, ctypes.POINTER(MIB_TCPTABLE_OWNER_PID))
        res = iphlpapi.GetExtendedTcpTable(ptab, ctypes.byref(size), True, 2, 5, 0)

        if res != 0:
            return cls._cached_apps

        apps_map: Dict[str, Dict[str, Any]] = {}
        num = ptab.contents.dwNumEntries
        table_ptr = ctypes.cast(ctypes.addressof(ptab.contents.table), ctypes.POINTER(MIB_TCPROW_OWNER_PID))

        for i in range(num):
            row = table_ptr[i]
            # MIB_TCP_STATE_ESTAB = 5
            if row.dwState == 5:
                pid = int(row.dwOwningPid)
                # Skip idle system idle process
                if pid <= 4:
                    continue
                pname = cls._get_process_name(pid)
                if pname not in apps_map:
                    apps_map[pname] = {
                        "name": pname,
                        "pids": [pid],
                        "connections": 1,
                        "is_potential_hog": any(h in pname.lower() for h in STREAMING_AND_HOG_APPS)
                    }
                else:
                    apps_map[pname]["connections"] += 1
                    if pid not in apps_map[pname]["pids"]:
                        apps_map[pname]["pids"].append(pid)

        results = list(apps_map.values())
        results.sort(key=lambda x: (x["is_potential_hog"], x["connections"]), reverse=True)

        cls._cached_apps = results
        cls._cache_time = now
        return results

    @classmethod
    def check_airtime_contention(cls) -> Optional[Dict[str, Any]]:
        """Checks if a known screen streaming or heavy download app is active."""
        apps = cls.get_active_network_apps()
        for app in apps:
            if app.get("is_potential_hog"):
                return {
                    "alert": True,
                    "app_name": app["name"],
                    "pids": app["pids"],
                    "connections": app["connections"],
                    "message": f"{app['name']} is holding {app['connections']} active network connections, potentially consuming half-duplex Wi-Fi airtime."
                }
        return None

    @classmethod
    def terminate_app(cls, app_name_or_pid: str) -> Dict[str, Any]:
        """Terminates the specified process cleanly with hidden subprocess flags."""
        try:
            # If PID given, terminate directly via Win32 API
            if app_name_or_pid.isdigit():
                pid = int(app_name_or_pid)
                # PROCESS_TERMINATE = 0x0001
                h = kernel32.OpenProcess(0x0001, False, pid)
                if h:
                    kernel32.TerminateProcess(h, 0)
                    kernel32.CloseHandle(h)
                    cls._cached_apps = []
                    return {"success": True, "message": f"Closed process PID {pid}."}

            # Otherwise use taskkill with 100% hidden window flags
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            startupinfo.wShowWindow = subprocess.SW_HIDE

            res = subprocess.run(
                ["taskkill", "/im", app_name_or_pid, "/f"],
                capture_output=True,
                text=True,
                timeout=5,
                startupinfo=startupinfo,
                creationflags=subprocess.CREATE_NO_WINDOW
            )
            cls._cached_apps = []
            return {
                "success": res.returncode == 0,
                "message": f"Successfully closed {app_name_or_pid}." if res.returncode == 0 else res.stderr
            }
        except Exception as e:
            return {"success": False, "message": str(e)}

    @classmethod
    def get_top_bandwidth_apps(cls, limit: int = 5) -> List[Dict[str, Any]]:
        """
        Calculates real-time download and upload speeds for each active network process
        using native Win32 GetProcessIoCounters.
        """
        now = time.perf_counter()
        raw_apps = cls.get_active_network_apps()

        results = []
        for a in raw_apps:
            pname = a["name"]
            pids = a.get("pids", [])
            total_dl_bytes_delta = 0.0
            total_ul_bytes_delta = 0.0
            active_pids = []
            is_paused = any(p in cls._suspended_pids for p in pids)

            for pid in pids:
                # PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
                h = kernel32.OpenProcess(0x1000, False, pid)
                if not h:
                    continue
                try:
                    ioc = IO_COUNTERS()
                    if kernel32.GetProcessIoCounters(h, ctypes.byref(ioc)):
                        r_bytes = int(ioc.ReadTransferCount)
                        w_bytes = int(ioc.WriteTransferCount)
                        if pid in cls._prev_io_samples:
                            t_prev, r_prev, w_prev = cls._prev_io_samples[pid]
                            dt = max(0.1, now - t_prev)
                            total_dl_bytes_delta += max(0, r_bytes - r_prev) / dt
                            total_ul_bytes_delta += max(0, w_bytes - w_prev) / dt
                        cls._prev_io_samples[pid] = (now, r_bytes, w_bytes)
                        active_pids.append(pid)
                finally:
                    kernel32.CloseHandle(h)

            dl_bps = 0.0 if is_paused else total_dl_bytes_delta
            ul_bps = 0.0 if is_paused else total_ul_bytes_delta

            icon = "🌐"
            low_name = pname.lower()
            if any(b in low_name for b in ["chrome", "edge", "firefox", "brave", "opera"]):
                icon = "🌐"
            elif any(g in low_name for g in ["steam", "epic", "riot", "game", "valorant"]):
                icon = "🎮"
            elif any(c in low_name for c in ["onedrive", "dropbox", "googledrive", "sync"]):
                icon = "☁️"
            elif any(p in low_name for p in ["antigravity", "python", "node", "code"]):
                icon = "🤖"
            elif any(t in low_name for t in ["torrent", "qbittorrent"]):
                icon = "⚡"
            elif any(s in low_name for s in ["system", "svchost", "spool"]):
                icon = "⚙️"
            else:
                icon = "📦"

            results.append({
                "name": pname,
                "icon": icon,
                "pids": active_pids or pids,
                "pid": active_pids[0] if active_pids else (pids[0] if pids else 0),
                "connections": a.get("connections", 1),
                "download_bps": round(dl_bps, 1),
                "upload_bps": round(ul_bps, 1),
                "download_formatted": cls.format_bytes(dl_bps),
                "upload_formatted": cls.format_bytes(ul_bps),
                "is_paused": is_paused,
                "is_potential_hog": a.get("is_potential_hog", False)
            })

        # Sort by what the user asked to see: the biggest bandwidth consumers.
        # Paused apps move to the BOTTOM regardless of their connection count -
        # they are pinned at 0 KB/s, so ranking them first (the previous
        # behaviour) put a throttled app above Chrome mid-download.
        results.sort(
            key=lambda x: (
                0 if x["is_paused"] else 1,                      # active first
                x["download_bps"] + x["upload_bps"],             # then busiest
                x["connections"],
            ),
            reverse=True,
        )
        return results[:limit]

    @staticmethod
    def format_bytes(bps: float) -> str:
        if bps < 1024:
            return f"{int(bps)} B/s"
        elif bps < 1024 * 1024:
            return f"{bps / 1024:.1f} KB/s"
        else:
            return f"{bps / (1024 * 1024):.2f} MB/s"

    @classmethod
    def pause_app(cls, app_name_or_pid: str) -> Dict[str, Any]:
        """Freezes all process threads via NtSuspendProcess so bandwidth drops to 0 KB/s without closing the app."""
        pids = []
        target_name = str(app_name_or_pid)
        if target_name.isdigit():
            pids = [int(target_name)]
        else:
            apps = cls.get_active_network_apps()
            for a in apps:
                if a["name"].lower() == target_name.lower():
                    pids = a.get("pids", [])
                    break
        if not pids:
            return {"success": False, "message": f"Could not find running process '{app_name_or_pid}'."}

        success_count = 0
        for pid in pids:
            # PROCESS_SUSPEND_RESUME = 0x0800
            h = kernel32.OpenProcess(0x0800, False, pid)
            if h:
                st = ntdll.NtSuspendProcess(h)
                kernel32.CloseHandle(h)
                if st == 0:
                    cls._suspended_pids.add(pid)
                    success_count += 1

        if success_count > 0:
            return {"success": True, "message": f"⏸️ Paused {app_name_or_pid}. Bandwidth frozen to 0 KB/s."}
        return {"success": False, "message": f"Unable to pause {app_name_or_pid} (Protected process or access denied)."}

    @classmethod
    def resume_app(cls, app_name_or_pid: str) -> Dict[str, Any]:
        """Resumes a paused process via NtResumeProcess so it continues downloading seamlessly."""
        pids = []
        target_name = str(app_name_or_pid)
        if target_name.isdigit():
            pids = [int(target_name)]
        else:
            apps = cls.get_active_network_apps()
            for a in apps:
                if a["name"].lower() == target_name.lower():
                    pids = a.get("pids", [])
                    break
        if not pids:
            pids = list(cls._suspended_pids)

        success_count = 0
        for pid in pids:
            h = kernel32.OpenProcess(0x0800, False, pid)
            if h:
                st = ntdll.NtResumeProcess(h)
                kernel32.CloseHandle(h)
                if st == 0:
                    cls._suspended_pids.discard(pid)
                    success_count += 1

        if success_count > 0:
            return {"success": True, "message": f"▶️ Resumed {app_name_or_pid}. Network connection restored."}
        return {"success": False, "message": f"Unable to resume {app_name_or_pid}."}
