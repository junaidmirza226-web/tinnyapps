"""
NetGuardian - which apps on this PC are using the network.

Speeds come from core.app_traffic (Windows kernel network events), so they are
network bytes only, never disk activity. When that meter is not running (no
administrator permission) this module returns no speeds at all rather than an
estimate, and the UI says why.

Actions offered: Stop App (closes the program). There is deliberately no
"Pause": freezing a process stops the whole app, not just its network use.
"""

import ctypes
import subprocess
import time
from ctypes import wintypes
from typing import Any, Dict, List, Optional

from core.app_traffic import get_meter, format_rate

iphlpapi = ctypes.WinDLL("iphlpapi.dll")
kernel32 = ctypes.windll.kernel32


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
    _fields_ = [("dwNumEntries", wintypes.DWORD), ("table", MIB_TCPROW_OWNER_PID * 1)]


# Programs that Stop App must never close: Windows itself, security software
# and NetGuardian. Killing these (now possible, since NetGuardian runs as admin)
# could crash or unprotect the PC.
PROTECTED_PROCESSES = {
    "system", "system idle process", "registry", "memory compression", "smss.exe",
    "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe",
    "lsaiso.exe", "svchost.exe", "dwm.exe", "explorer.exe", "fontdrvhost.exe",
    "spoolsv.exe", "msmpeng.exe", "nissrv.exe", "securityhealthservice.exe",
    "mpdefendercoreservice.exe", "searchindexer.exe", "sihost.exe", "ctfmon.exe",
    "audiodg.exe", "wudfhost.exe", "conhost.exe", "taskhostw.exe",
    "runtimebroker.exe", "startmenuexperiencehost.exe", "shellexperiencehost.exe",
    "netguardian.exe",
}

# Alert when one app moves this much (bytes/s) - enough to slow a typical line.
BUSY_DOWN_BPS = 1024 * 1024        # 1 MB/s  (~8 Mbps)
BUSY_UP_BPS = 256 * 1024           # 256 KB/s (~2 Mbps)
ALERT_AFTER_SECONDS = 4.0          # must stay busy this long before we warn
ALERT_HOLD_SECONDS = 15.0          # keep the warning up this long after it calms


def is_protected(name: str) -> bool:
    low = (name or "").strip().lower()
    return low in PROTECTED_PROCESSES or low.startswith("closed app")


def app_icon(name: str) -> str:
    low = (name or "").lower()
    if any(b in low for b in ("chrome", "msedge", "firefox", "brave", "opera")):
        return "🌐"
    if any(g in low for g in ("steam", "epic", "riot", "game", "valorant")):
        return "🎮"
    if any(c in low for c in ("onedrive", "dropbox", "googledrive", "sync")):
        return "☁️"
    if any(t in low for t in ("torrent",)):
        return "⚡"
    if is_protected(name):
        return "⚙️"
    return "📦"


class ProcessMonitor:
    _conn_cache_time: float = 0.0
    _conn_cache: Dict[int, int] = {}

    @staticmethod
    def _process_name(pid: int) -> str:
        h = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return ""
        try:
            buf = ctypes.create_unicode_buffer(260)
            size = wintypes.DWORD(260)
            if kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                return buf.value.split("\\")[-1]
            return ""
        finally:
            kernel32.CloseHandle(h)

    @classmethod
    def _connections_by_pid(cls) -> Dict[int, int]:
        """Open (ESTABLISHED) IPv4 TCP connections per process. Cached 2.5 s."""
        now = time.time()
        if now - cls._conn_cache_time < 2.5:
            return cls._conn_cache
        size = wintypes.DWORD(0)
        iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), True, 2, 5, 0)
        counts: Dict[int, int] = {}
        if size.value:
            buf = (ctypes.c_byte * size.value)()
            ptab = ctypes.cast(buf, ctypes.POINTER(MIB_TCPTABLE_OWNER_PID))
            if iphlpapi.GetExtendedTcpTable(ptab, ctypes.byref(size), True, 2, 5, 0) == 0:
                rows = ctypes.cast(ctypes.addressof(ptab.contents.table),
                                   ctypes.POINTER(MIB_TCPROW_OWNER_PID))
                for i in range(ptab.contents.dwNumEntries):
                    if rows[i].dwState == 5:  # ESTABLISHED
                        pid = int(rows[i].dwOwningPid)
                        counts[pid] = counts.get(pid, 0) + 1
        cls._conn_cache, cls._conn_cache_time = counts, now
        return counts

    # ----------------------------------------------------------------- #
    @classmethod
    def meter_status(cls) -> Dict[str, Any]:
        return get_meter().status()

    @classmethod
    def get_top_bandwidth_apps(cls, limit: int = 5) -> List[Dict[str, Any]]:
        """
        Apps ranked by real network bytes/s (download + upload). Empty when the
        meter is not running - the UI then explains that admin is needed.
        """
        rows = get_meter().top_apps()
        conns = cls._connections_by_pid()
        out = []
        for r in rows[:limit]:
            name = r["name"]
            out.append({
                "name": name,
                "icon": app_icon(name),
                "pids": list(r["pids"]),
                "pid": r["pids"][0] if r["pids"] else 0,
                "connections": sum(conns.get(p, 0) for p in r["pids"]),
                "download_bps": r["download_bps"],
                "upload_bps": r["upload_bps"],
                "download_formatted": r["download_formatted"],
                "upload_formatted": r["upload_formatted"],
                "can_stop": not is_protected(name),
                "source": "windows_network_events",
            })
        return out

    _busy_since: Dict[str, float] = {}
    _last_alert: Optional[Dict[str, Any]] = None
    _last_alert_time: float = 0.0

    @classmethod
    def check_airtime_contention(cls) -> Optional[Dict[str, Any]]:
        """
        Alerts only when an app has been moving a lot of data for a few
        seconds, and keeps the alert up briefly after it calms down, so the
        banner never blinks on and off.
        """
        now = time.time()
        busy_now = set()
        alert = None
        for app in get_meter().top_apps():
            down, up = app["download_bps"], app["upload_bps"]
            if down >= BUSY_DOWN_BPS or up >= BUSY_UP_BPS:
                busy_now.add(app["name"])
                since = cls._busy_since.setdefault(app["name"], now)
                if alert is None and now - since >= ALERT_AFTER_SECONDS:
                    alert = cls._make_alert(app)
        cls._busy_since = {n: t for n, t in cls._busy_since.items() if n in busy_now}
        if alert:
            cls._last_alert, cls._last_alert_time = alert, now
            return alert
        if cls._last_alert and now - cls._last_alert_time < ALERT_HOLD_SECONDS:
            return cls._last_alert
        cls._last_alert = None
        return None

    @staticmethod
    def _make_alert(app: Dict[str, Any]) -> Dict[str, Any]:
        down, up = app["download_bps"], app["upload_bps"]
        return {
            "alert": True,
            "app_name": app["name"],
            "pids": list(app["pids"]),
            "can_stop": not is_protected(app["name"]),
            "message": (f"{app['name']} is using {format_rate(down)} down and "
                        f"{format_rate(up)} up right now. That can slow everything "
                        f"else on this PC."),
        }

    @classmethod
    def terminate_app(cls, app_name_or_pid: str) -> Dict[str, Any]:
        """Closes a program (all its processes). Refuses Windows and security processes."""
        target = str(app_name_or_pid).strip()
        name = cls._process_name(int(target)) if target.isdigit() else target
        if not name:
            return {"success": False, "message": "That app has already closed."}
        if is_protected(name):
            return {"success": False,
                    "message": f"{name} is part of Windows or your security software, "
                               f"so NetGuardian will not close it."}
        try:
            if target.isdigit():
                h = kernel32.OpenProcess(0x0001, False, int(target))  # PROCESS_TERMINATE
                if h:
                    ok = bool(kernel32.TerminateProcess(h, 0))
                    kernel32.CloseHandle(h)
                    if ok:
                        return {"success": True, "message": f"Closed {name}."}
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            si.wShowWindow = subprocess.SW_HIDE
            res = subprocess.run(["taskkill", "/im", name, "/f"], capture_output=True,
                                 text=True, timeout=5, startupinfo=si,
                                 creationflags=subprocess.CREATE_NO_WINDOW)
            if res.returncode == 0:
                return {"success": True, "message": f"Closed {name}."}
            return {"success": False,
                    "message": f"Windows would not close {name}: {res.stderr.strip()}"}
        except Exception as e:
            return {"success": False, "message": str(e)}

    @staticmethod
    def format_bytes(bps: float) -> str:
        return format_rate(bps)
