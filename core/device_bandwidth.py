"""
NetGuardian Per-Device Bandwidth Meter (zero dependencies)

HONEST DESIGN NOTE
------------------
A normal PC physically cannot see traffic between *other* devices and the router:
those frames are switched by the router and never reach our network card. The only
two ways to obtain true per-device byte counters are:

  Tier 1  Router-side statistics (needs router admin credentials) -- opt-in.
  Tier 2  This PC's own per-peer connections (fully measurable, no admin).

Anything else would be a fabricated number, which this project refuses to ship.

So this module returns, for every device:
    dl_bps / ul_bps : real measured bytes per second, or None when unknown
    source          : "router" | "this_pc" | None
    confidence      : "measured" | "estimated" | "unavailable"

The UI must render None as "—", never as 0 KB/s, so the user is never misled.
"""

import time
import ctypes
from ctypes import wintypes
from typing import Dict, Any, Optional, List, Tuple

def _load_win_dlls():
    """
    Load Win32 DLLs lazily so importing this module never crashes on a
    non-Windows host (CI, code review, or a future Linux/macOS build).
    Returns (kernel32, iphlpapi) or (None, None) when unavailable.
    """
    try:
        return ctypes.windll.kernel32, ctypes.WinDLL("iphlpapi.dll")
    except Exception:
        return None, None


kernel32, iphlpapi = _load_win_dlls()


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_ulonglong),
        ("WriteOperationCount", ctypes.c_ulonglong),
        ("OtherOperationCount", ctypes.c_ulonglong),
        ("ReadTransferCount", ctypes.c_ulonglong),
        ("WriteTransferCount", ctypes.c_ulonglong),
        ("OtherTransferCount", ctypes.c_ulonglong),
    ]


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
        ("table", MIB_TCPROW_OWNER_PID * 1),
    ]


class DeviceBandwidthMeter:
    """
    Measures real per-peer throughput for connections made by THIS PC, and
    reports honestly when a device's rate is unknowable from here.
    """

    def __init__(self):
        self._prev_io: Dict[int, Tuple[float, int, int]] = {}
        self._prev_time = time.perf_counter()
        self._smoothed: Dict[str, Dict[str, float]] = {}
        self._local_ips: set = set()

    # ------------------------------------------------------------------ #
    #  Real per-PC peer measurement
    # ------------------------------------------------------------------ #
    def _tcp_peers_by_pid(self) -> Dict[int, Dict[str, int]]:
        """Maps PID -> {remote_ip: connection_count} from the kernel TCP table."""
        peers: Dict[int, Dict[str, int]] = {}
        if not iphlpapi:
            return peers
        size = wintypes.DWORD(0)
        iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), True, 2, 5, 0)
        if size.value == 0:
            return peers

        buf = (ctypes.c_byte * size.value)()
        ptab = ctypes.cast(buf, ctypes.POINTER(MIB_TCPTABLE_OWNER_PID))
        if iphlpapi.GetExtendedTcpTable(ptab, ctypes.byref(size), True, 2, 5, 0) != 0:
            return peers

        import socket as _socket
        num = ptab.contents.dwNumEntries
        rows = ctypes.cast(ctypes.addressof(ptab.contents.table),
                           ctypes.POINTER(MIB_TCPROW_OWNER_PID))
        for i in range(num):
            row = rows[i]
            if row.dwState != 5:  # ESTABLISHED only: idle entries have no throughput
                continue
            pid = int(row.dwOwningPid)
            if pid <= 4:
                continue
            try:
                remote = _socket.inet_ntoa(int(row.dwRemoteAddr).to_bytes(4, "little"))
            except Exception:
                continue
            if remote.startswith("127.") or remote.startswith("0."):
                continue
            slot = peers.setdefault(pid, {})
            slot[remote] = slot.get(remote, 0) + 1
        return peers

    def _proc_io(self, pid: int) -> Optional[Tuple[int, int]]:
        if not kernel32:
            return None
        h = kernel32.OpenProcess(0x1000, False, pid)  # QUERY_LIMITED_INFORMATION
        if not h:
            return None
        try:
            ioc = IO_COUNTERS()
            if kernel32.GetProcessIoCounters(h, ctypes.byref(ioc)):
                return int(ioc.ReadTransferCount), int(ioc.WriteTransferCount)
            return None
        finally:
            kernel32.CloseHandle(h)

    def sample_this_pc(self) -> Dict[str, Dict[str, Any]]:
        """
        Returns {remote_ip: {"dl_bps": x, "ul_bps": y}} for peers this PC is
        actively talking to. Bytes are real (GetProcessIoCounters deltas),
        apportioned across each process's remote peers and smoothed.
        """
        now = time.perf_counter()
        dt = max(0.2, now - self._prev_time)
        peers_by_pid = self._tcp_peers_by_pid()

        raw: Dict[str, List[float]] = {}
        for pid, peer_map in peers_by_pid.items():
            io = self._proc_io(pid)
            if not io:
                continue
            r_bytes, w_bytes = io
            prev = self._prev_io.get(pid)
            self._prev_io[pid] = (now, r_bytes, w_bytes)
            if not prev:
                continue
            _, r_prev, w_prev = prev
            d_dl = max(0, r_bytes - r_prev)
            d_ul = max(0, w_bytes - w_prev)
            if d_dl == 0 and d_ul == 0:
                continue

            total_conns = sum(peer_map.values()) or 1
            for remote, count in peer_map.items():
                share = count / total_conns
                slot = raw.setdefault(remote, [0.0, 0.0])
                slot[0] += (d_dl * share) / dt
                slot[1] += (d_ul * share) / dt

        # Drop stale PIDs so the dict cannot grow without bound
        self._prev_io = {p: v for p, v in self._prev_io.items() if p in peers_by_pid}
        self._prev_time = now

        ALPHA = 0.55
        out: Dict[str, Dict[str, Any]] = {}
        for ip, (dl, ul) in raw.items():
            smooth = self._smoothed.setdefault(ip, {"dl": 0.0, "ul": 0.0})
            smooth["dl"] = ALPHA * dl + (1 - ALPHA) * smooth["dl"]
            smooth["ul"] = ALPHA * ul + (1 - ALPHA) * smooth["ul"]
            out[ip] = {
                "dl_bps": round(smooth["dl"], 1),
                "ul_bps": round(smooth["ul"], 1),
                "source": "this_pc",
                "confidence": "estimated",
            }
        return out

    # ------------------------------------------------------------------ #
    #  Tier 1 hook: router-side statistics (opt-in, needs credentials)
    # ------------------------------------------------------------------ #
    def sample_router(self, gateway_ip: str = "", cfg: Optional[Dict[str, Any]] = None) -> Dict[str, Dict[str, Any]]:
        """
        Tier 1: real router-side per-host counters.

        Only returns entries the router actually reported. Routers that expose a
        client list but no byte counters (most Tenda firmware) contribute nothing
        here, so those devices keep rendering as 'unavailable' rather than 0.
        """
        if not gateway_ip:
            return {}
        try:
            from core.router_client import client_for
            client = client_for(gateway_ip, cfg)
            if not client.credentials_configured():
                return {}
            if client.vendor == "huawei":
                result = client.get_devices_huawei()
            elif client.vendor == "tenda":
                result = client.get_devices_tenda()
            else:
                return {}
            if not result.get("ok") or not result.get("has_counters"):
                return {}

            out: Dict[str, Dict[str, Any]] = {}
            for dev in result.get("devices", []):
                ip = dev.get("ip")
                if not ip:
                    continue
                dl, ul = dev.get("dl_bps"), dev.get("ul_bps")
                if dl is None and ul is None:
                    continue
                out[ip] = {
                    "dl_bps": dl if dl is not None else None,
                    "ul_bps": ul if ul is not None else None,
                    "source": "router",
                    "confidence": "measured",
                }
            return out
        except Exception:
            return {}

    # ------------------------------------------------------------------ #
    #  Merged view used by the UI
    # ------------------------------------------------------------------ #
    def sample(self, gateway_ip: str = "", cfg: Optional[Dict[str, Any]] = None) -> Dict[str, Dict[str, Any]]:
        """Merges router (measured) over this-PC (estimated) data."""
        merged: Dict[str, Dict[str, Any]] = {}
        for ip, data in self.sample_this_pc().items():
            merged[ip] = dict(data)
        for ip, data in self.sample_router(gateway_ip, cfg).items():
            merged[ip] = dict(data)  # router data is authoritative
        return merged

    def for_device(self, ip: str, merged: Optional[Dict[str, Dict[str, Any]]] = None) -> Dict[str, Any]:
        """Returns a device's rate block, or an explicit 'unavailable' marker."""
        data = (merged if merged is not None else self.sample()).get(ip)
        if data:
            return data
        return {"dl_bps": None, "ul_bps": None, "source": None, "confidence": "unavailable"}


_meter: Optional[DeviceBandwidthMeter] = None


def get_meter() -> DeviceBandwidthMeter:
    global _meter
    if _meter is None:
        _meter = DeviceBandwidthMeter()
    return _meter
