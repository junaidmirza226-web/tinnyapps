"""
NetGuardian - real per-app network use (ETW).

Windows already counts every network send/receive per process inside the
kernel and publishes it through the "Microsoft-Windows-Kernel-Network" event
provider. This module listens to that provider in real time and adds up the
bytes each app actually sent and received.

Why ETW and not GetProcessIoCounters: IO counters mix disk, pipes and network
together, so a game reading its install folder would look like a huge download.
ETW events are emitted by the TCP/IP stack itself, so the numbers here are
network bytes only (loopback traffic inside this PC is skipped).

Starting a kernel-provider session needs administrator rights. Without them
the meter reports state "needs_admin" and never shows a guessed number.
"""

import ctypes
import math
import os
import struct
import threading
import time
import uuid
from ctypes import wintypes
from typing import Any, Dict, List, Optional

# --------------------------------------------------------------------------- #
#  Win32 / ETW definitions
# --------------------------------------------------------------------------- #

SESSION_NAME = "NetGuardian-AppTraffic"
SMOOTHING_SECONDS = 4.0   # readable list: averages out one-second bursts
MIN_SHOWN_BPS = 100.0     # below this an app drops off the list

# {7DD42A49-5329-4832-8DFD-43D979153A88} Microsoft-Windows-Kernel-Network
KERNEL_NETWORK_GUID = "7DD42A49-5329-4832-8DFD-43D979153A88"
KEYWORD_IPV4 = 0x10
KEYWORD_IPV6 = 0x20

# Event id -> (direction, is_ipv6). Verified with
# `wevtutil gp Microsoft-Windows-Kernel-Network /ge:true /gm:true`:
#   10/26 TCP transmitted, 11/27 TCP received, 42/58 UDP transmitted,
#   43/59 UDP received. Payload: PID u32, size u32, daddr, saddr, ...
# Retransmits (14/30) and "copied on behalf of user" (18/34) are skipped on
# purpose: counting them would double-count the same bytes.
EVENT_MAP = {
    10: ("up", False), 11: ("down", False),
    26: ("up", True), 27: ("down", True),
    42: ("up", False), 43: ("down", False),
    58: ("up", True), 59: ("down", True),
}

ERROR_SUCCESS = 0
ERROR_ACCESS_DENIED = 5
ERROR_ALREADY_EXISTS = 183
ERROR_WMI_INSTANCE_NOT_FOUND = 4201

WNODE_FLAG_TRACED_GUID = 0x00020000
EVENT_TRACE_REAL_TIME_MODE = 0x00000100
EVENT_TRACE_CONTROL_STOP = 1
EVENT_CONTROL_CODE_ENABLE_PROVIDER = 1
TRACE_LEVEL_INFORMATION = 4
PROCESS_TRACE_MODE_REAL_TIME = 0x00000100
PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000
INVALID_PROCESSTRACE_HANDLE = 0xFFFFFFFFFFFFFFFF

TRACEHANDLE = ctypes.c_uint64


class GUID(ctypes.Structure):
    _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD),
                ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]

    @classmethod
    def from_string(cls, text: str) -> "GUID":
        g = cls()
        ctypes.memmove(ctypes.byref(g), uuid.UUID(text).bytes_le, 16)
        return g


class WNODE_HEADER(ctypes.Structure):
    _fields_ = [("BufferSize", wintypes.ULONG), ("ProviderId", wintypes.ULONG),
                ("HistoricalContext", ctypes.c_uint64), ("TimeStamp", ctypes.c_int64),
                ("Guid", GUID), ("ClientContext", wintypes.ULONG),
                ("Flags", wintypes.ULONG)]


class EVENT_TRACE_PROPERTIES(ctypes.Structure):
    _fields_ = [("Wnode", WNODE_HEADER), ("BufferSize", wintypes.ULONG),
                ("MinimumBuffers", wintypes.ULONG), ("MaximumBuffers", wintypes.ULONG),
                ("MaximumFileSize", wintypes.ULONG), ("LogFileMode", wintypes.ULONG),
                ("FlushTimer", wintypes.ULONG), ("EnableFlags", wintypes.ULONG),
                ("AgeLimit", wintypes.LONG), ("NumberOfBuffers", wintypes.ULONG),
                ("FreeBuffers", wintypes.ULONG), ("EventsLost", wintypes.ULONG),
                ("BuffersWritten", wintypes.ULONG), ("LogBuffersLost", wintypes.ULONG),
                ("RealTimeBuffersLost", wintypes.ULONG), ("LoggerThreadId", wintypes.HANDLE),
                ("LogFileNameOffset", wintypes.ULONG), ("LoggerNameOffset", wintypes.ULONG)]


class EVENT_DESCRIPTOR(ctypes.Structure):
    _fields_ = [("Id", wintypes.USHORT), ("Version", ctypes.c_ubyte),
                ("Channel", ctypes.c_ubyte), ("Level", ctypes.c_ubyte),
                ("Opcode", ctypes.c_ubyte), ("Task", wintypes.USHORT),
                ("Keyword", ctypes.c_uint64)]


class EVENT_HEADER(ctypes.Structure):
    _fields_ = [("Size", wintypes.USHORT), ("HeaderType", wintypes.USHORT),
                ("Flags", wintypes.USHORT), ("EventProperty", wintypes.USHORT),
                ("ThreadId", wintypes.ULONG), ("ProcessId", wintypes.ULONG),
                ("TimeStamp", ctypes.c_int64), ("ProviderId", GUID),
                ("EventDescriptor", EVENT_DESCRIPTOR), ("ProcessorTime", ctypes.c_uint64),
                ("ActivityId", GUID)]


class ETW_BUFFER_CONTEXT(ctypes.Structure):
    _fields_ = [("ProcessorNumber", ctypes.c_ubyte), ("Alignment", ctypes.c_ubyte),
                ("LoggerId", wintypes.USHORT)]


class EVENT_RECORD(ctypes.Structure):
    _fields_ = [("EventHeader", EVENT_HEADER), ("BufferContext", ETW_BUFFER_CONTEXT),
                ("ExtendedDataCount", wintypes.USHORT), ("UserDataLength", wintypes.USHORT),
                ("ExtendedData", ctypes.c_void_p), ("UserData", ctypes.c_void_p),
                ("UserContext", ctypes.c_void_p)]


class EVENT_TRACE_HEADER(ctypes.Structure):
    _fields_ = [("Size", wintypes.USHORT), ("FieldTypeFlags", wintypes.USHORT),
                ("Version", wintypes.ULONG), ("ThreadId", wintypes.ULONG),
                ("ProcessId", wintypes.ULONG), ("TimeStamp", ctypes.c_int64),
                ("Guid", GUID), ("ProcessorTime", ctypes.c_uint64)]


class EVENT_TRACE(ctypes.Structure):
    _fields_ = [("Header", EVENT_TRACE_HEADER), ("InstanceId", wintypes.ULONG),
                ("ParentInstanceId", wintypes.ULONG), ("ParentGuid", GUID),
                ("MofData", ctypes.c_void_p), ("MofLength", wintypes.ULONG),
                ("ClientContext", wintypes.ULONG)]


class SYSTEMTIME(ctypes.Structure):
    _fields_ = [(n, wintypes.WORD) for n in
                ("wYear", "wMonth", "wDayOfWeek", "wDay", "wHour",
                 "wMinute", "wSecond", "wMilliseconds")]


class TIME_ZONE_INFORMATION(ctypes.Structure):
    _fields_ = [("Bias", wintypes.LONG), ("StandardName", ctypes.c_wchar * 32),
                ("StandardDate", SYSTEMTIME), ("StandardBias", wintypes.LONG),
                ("DaylightName", ctypes.c_wchar * 32), ("DaylightDate", SYSTEMTIME),
                ("DaylightBias", wintypes.LONG)]


class TRACE_LOGFILE_HEADER(ctypes.Structure):
    _fields_ = [("BufferSize", wintypes.ULONG), ("Version", wintypes.ULONG),
                ("ProviderVersion", wintypes.ULONG), ("NumberOfProcessors", wintypes.ULONG),
                ("EndTime", ctypes.c_int64), ("TimerResolution", wintypes.ULONG),
                ("MaximumFileSize", wintypes.ULONG), ("LogFileMode", wintypes.ULONG),
                ("BuffersWritten", wintypes.ULONG), ("LogInstanceGuid", GUID),
                ("LoggerName", ctypes.c_void_p), ("LogFileName", ctypes.c_void_p),
                ("TimeZone", TIME_ZONE_INFORMATION), ("BootTime", ctypes.c_int64),
                ("PerfFreq", ctypes.c_int64), ("StartTime", ctypes.c_int64),
                ("ReservedFlags", wintypes.ULONG), ("BuffersLost", wintypes.ULONG)]


EVENT_RECORD_CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.POINTER(EVENT_RECORD))
BUFFER_CALLBACK = ctypes.WINFUNCTYPE(wintypes.ULONG, ctypes.c_void_p)


class EVENT_TRACE_LOGFILEW(ctypes.Structure):
    _fields_ = [("LogFileName", wintypes.LPWSTR), ("LoggerName", wintypes.LPWSTR),
                ("CurrentTime", ctypes.c_int64), ("BuffersRead", wintypes.ULONG),
                ("ProcessTraceMode", wintypes.ULONG), ("CurrentEvent", EVENT_TRACE),
                ("LogfileHeader", TRACE_LOGFILE_HEADER), ("BufferCallback", BUFFER_CALLBACK),
                ("BufferSize", wintypes.ULONG), ("Filled", wintypes.ULONG),
                ("EventsLost", wintypes.ULONG), ("EventRecordCallback", EVENT_RECORD_CALLBACK),
                ("IsKernelTrace", wintypes.ULONG), ("Context", ctypes.c_void_p)]


def _props_buffer() -> ctypes.Array:
    """EVENT_TRACE_PROPERTIES followed by room for the session name."""
    size = ctypes.sizeof(EVENT_TRACE_PROPERTIES) + 1024
    buf = (ctypes.c_byte * size)()
    props = EVENT_TRACE_PROPERTIES.from_buffer(buf)
    props.Wnode.BufferSize = size
    props.Wnode.Flags = WNODE_FLAG_TRACED_GUID
    props.Wnode.ClientContext = 1  # QueryPerformanceCounter timestamps
    props.Wnode.Guid = GUID.from_string(str(uuid.uuid4()))
    props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE
    props.BufferSize = 64          # KB per buffer
    props.MinimumBuffers = 8
    props.MaximumBuffers = 64
    props.FlushTimer = 1           # deliver events at least every second
    props.LoggerNameOffset = ctypes.sizeof(EVENT_TRACE_PROPERTIES)
    return buf


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


# --------------------------------------------------------------------------- #
#  Pure helpers (unit-tested without admin)
# --------------------------------------------------------------------------- #

def parse_network_event(event_id: int, payload: bytes) -> Optional[tuple]:
    """
    Turns one Kernel-Network event payload into (pid, direction, size).
    Returns None for events we do not count or for loopback traffic
    (traffic inside this PC never touches the network).
    """
    info = EVENT_MAP.get(event_id)
    if info is None:
        return None
    direction, ipv6 = info
    need = 8 + (32 if ipv6 else 8)
    if len(payload) < need:
        return None
    pid, size = struct.unpack_from("<II", payload, 0)
    if ipv6:
        daddr, saddr = payload[8:24], payload[24:40]
        loop = b"\x00" * 15 + b"\x01"
        if daddr == loop or saddr == loop:
            return None
        # IPv4-mapped loopback (::ffff:127.x.x.x)
        mapped = b"\x00" * 10 + b"\xff\xff\x7f"
        if daddr[:13] == mapped or saddr[:13] == mapped:
            return None
    else:
        if payload[8] == 127 or payload[12] == 127:
            return None
    return pid, direction, size


def format_rate(bps: float) -> str:
    if bps < 1024:
        return f"{int(bps)} B/s"
    if bps < 1024 * 1024:
        return f"{bps / 1024:.1f} KB/s"
    return f"{bps / (1024 * 1024):.2f} MB/s"


# --------------------------------------------------------------------------- #
#  Meter
# --------------------------------------------------------------------------- #

class AppTrafficMeter:
    """Listens to kernel network events and reports bytes/s per app."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._totals: Dict[int, List[int]] = {}      # pid -> [down, up] bytes since start
        self._prev: Dict[int, List[int]] = {}
        self._prev_time = 0.0
        self._last_rates: List[Dict[str, Any]] = []
        self._names: Dict[int, str] = {}
        self._smooth: Dict[str, Dict[str, Any]] = {}   # name -> smoothed row
        self._state = "stopped"                         # stopped|running|needs_admin|error
        self._error = ""
        self._session = TRACEHANDLE(0)
        self._trace = TRACEHANDLE(INVALID_PROCESSTRACE_HANDLE)
        self._thread: Optional[threading.Thread] = None
        self._events_seen = 0
        # Keep the callback object alive for as long as the trace runs.
        self._callback = EVENT_RECORD_CALLBACK(self._on_event)

    # ----------------------------------------------------------------- #
    def _on_event(self, record_ptr) -> None:
        try:
            rec = record_ptr.contents
            eid = rec.EventHeader.EventDescriptor.Id
            if eid not in EVENT_MAP or not rec.UserData:
                return
            payload = ctypes.string_at(rec.UserData, rec.UserDataLength)
            parsed = parse_network_event(eid, payload)
            if parsed is None:
                return
            pid, direction, size = parsed
            slot = self._totals.get(pid)
            if slot is None:
                slot = self._totals[pid] = [0, 0]
            slot[0 if direction == "down" else 1] += size
            self._events_seen += 1
        except Exception:
            pass

    # ----------------------------------------------------------------- #
    def start(self) -> Dict[str, Any]:
        if self._state == "running":
            return self.status()
        if os.name != "nt":
            self._state, self._error = "error", "Windows only."
            return self.status()
        if not is_admin():
            self._state = "needs_admin"
            self._error = "NetGuardian needs administrator permission to see which apps use the internet."
            return self.status()

        advapi = ctypes.windll.advapi32
        advapi.StartTraceW.argtypes = [ctypes.POINTER(TRACEHANDLE), wintypes.LPCWSTR, ctypes.c_void_p]
        advapi.ControlTraceW.argtypes = [TRACEHANDLE, wintypes.LPCWSTR, ctypes.c_void_p, wintypes.ULONG]
        advapi.EnableTraceEx2.argtypes = [TRACEHANDLE, ctypes.POINTER(GUID), wintypes.ULONG,
                                          ctypes.c_ubyte, ctypes.c_uint64, ctypes.c_uint64,
                                          wintypes.ULONG, ctypes.c_void_p]
        advapi.OpenTraceW.argtypes = [ctypes.POINTER(EVENT_TRACE_LOGFILEW)]
        advapi.OpenTraceW.restype = TRACEHANDLE
        advapi.ProcessTrace.argtypes = [ctypes.POINTER(TRACEHANDLE), wintypes.ULONG,
                                        ctypes.c_void_p, ctypes.c_void_p]
        advapi.CloseTrace.argtypes = [TRACEHANDLE]

        # A previous run that crashed leaves its session behind: stop it first.
        self._stop_session(advapi)

        buf = _props_buffer()
        rc = advapi.StartTraceW(ctypes.byref(self._session), SESSION_NAME, buf)
        if rc == ERROR_ALREADY_EXISTS:
            self._stop_session(advapi)
            buf = _props_buffer()
            rc = advapi.StartTraceW(ctypes.byref(self._session), SESSION_NAME, buf)
        if rc != ERROR_SUCCESS:
            self._state = "needs_admin" if rc == ERROR_ACCESS_DENIED else "error"
            self._error = f"Windows refused to start network tracing (code {rc})."
            return self.status()

        provider = GUID.from_string(KERNEL_NETWORK_GUID)
        rc = advapi.EnableTraceEx2(self._session, ctypes.byref(provider),
                                   EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_INFORMATION,
                                   KEYWORD_IPV4 | KEYWORD_IPV6, 0, 0, None)
        if rc != ERROR_SUCCESS:
            self._stop_session(advapi)
            self._state, self._error = "error", f"Could not enable the network provider (code {rc})."
            return self.status()

        logfile = EVENT_TRACE_LOGFILEW()
        logfile.LoggerName = SESSION_NAME
        logfile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD
        logfile.EventRecordCallback = self._callback
        handle = advapi.OpenTraceW(ctypes.byref(logfile))
        if handle == INVALID_PROCESSTRACE_HANDLE:
            err = ctypes.GetLastError()
            self._stop_session(advapi)
            self._state, self._error = "error", f"Could not open the network trace (code {err})."
            return self.status()
        self._trace = TRACEHANDLE(handle)

        def _pump():
            advapi.ProcessTrace(ctypes.byref(self._trace), 1, None, None)
            # ProcessTrace only returns when the session stops.
            if self._state == "running":
                self._state, self._error = "error", "Network tracing stopped unexpectedly."

        self._prev_time = time.perf_counter()
        self._state, self._error = "running", ""
        self._thread = threading.Thread(target=_pump, name="ng-etw", daemon=True)
        self._thread.start()
        return self.status()

    def _stop_session(self, advapi) -> None:
        buf = _props_buffer()
        advapi.ControlTraceW(0, SESSION_NAME, buf, EVENT_TRACE_CONTROL_STOP)

    def stop(self) -> None:
        if os.name != "nt":
            return
        was_running = self._state == "running"
        self._state = "stopped"
        if not was_running:
            return
        advapi = ctypes.windll.advapi32
        try:
            self._stop_session(advapi)
            if self._trace.value != INVALID_PROCESSTRACE_HANDLE:
                advapi.CloseTrace(self._trace)
        except Exception:
            pass

    # ----------------------------------------------------------------- #
    def status(self) -> Dict[str, Any]:
        return {"state": self._state, "message": self._error,
                "events_seen": self._events_seen}

    @staticmethod
    def _process_name(pid: int) -> str:
        if pid == 0:
            return ""
        if pid == 4:
            return "System"
        k32 = ctypes.windll.kernel32
        h = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return ""
        try:
            buf = ctypes.create_unicode_buffer(260)
            size = wintypes.DWORD(260)
            if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                return buf.value.split("\\")[-1]
            return ""
        finally:
            k32.CloseHandle(h)

    def _name_for(self, pid: int) -> str:
        name = self._names.get(pid)
        if not name:
            name = self._process_name(pid)
            if name:
                self._names[pid] = name
        return name or f"Closed app (#{pid})"

    def top_apps(self, min_interval: float = 0.8) -> List[Dict[str, Any]]:
        """
        Bytes/s per app since the previous call, busiest first, grouped by
        program name (all chrome.exe processes become one row).
        """
        if self._state != "running":
            return []
        now = time.perf_counter()
        dt = now - self._prev_time
        if dt < min_interval:
            return self._last_rates
        totals = {pid: list(v) for pid, v in list(self._totals.items())}

        by_name: Dict[str, Dict[str, Any]] = {}
        for pid, (down, up) in totals.items():
            prev = self._prev.get(pid, [0, 0])
            d_rate = max(0, down - prev[0]) / dt
            u_rate = max(0, up - prev[1]) / dt
            if d_rate <= 0 and u_rate <= 0:
                continue
            name = self._name_for(pid)
            row = by_name.setdefault(name, {"name": name, "pids": [],
                                            "download_bps": 0.0, "upload_bps": 0.0})
            row["pids"].append(pid)
            row["download_bps"] += d_rate
            row["upload_bps"] += u_rate

        self._prev = totals
        self._prev_time = now

        # Smooth over ~4 seconds so the list stays readable: one-second bursts
        # no longer reshuffle the order or make rows blink in and out. The
        # first reading of an app is shown as measured.
        alpha = 1.0 - math.exp(-dt / SMOOTHING_SECONDS)
        for name in set(self._smooth) | set(by_name):
            raw = by_name.get(name)
            old = self._smooth.get(name)
            if old is None:
                self._smooth[name] = dict(raw)
                continue
            d = raw["download_bps"] if raw else 0.0
            u = raw["upload_bps"] if raw else 0.0
            old["download_bps"] += alpha * (d - old["download_bps"])
            old["upload_bps"] += alpha * (u - old["upload_bps"])
            if raw:
                old["pids"] = raw["pids"]
            if old["download_bps"] + old["upload_bps"] < MIN_SHOWN_BPS:
                del self._smooth[name]

        rows = sorted((dict(r, pids=list(r["pids"])) for r in self._smooth.values()),
                      key=lambda r: r["download_bps"] + r["upload_bps"], reverse=True)
        for r in rows:
            r["download_bps"] = round(r["download_bps"], 1)
            r["upload_bps"] = round(r["upload_bps"], 1)
            r["download_formatted"] = format_rate(r["download_bps"])
            r["upload_formatted"] = format_rate(r["upload_bps"])
        self._last_rates = rows
        return rows


_METER: Optional[AppTrafficMeter] = None
_METER_LOCK = threading.Lock()


def get_meter() -> AppTrafficMeter:
    global _METER
    with _METER_LOCK:
        if _METER is None:
            _METER = AppTrafficMeter()
        return _METER
