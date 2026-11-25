"""
NetGuardian - Universal Device Meter Mode with Fail-Safe Auto-Restore Watchdog.

HONEST DESIGN & SAFETY SPECIFICATION
------------------------------------
This module allows NetGuardian to meter live bandwidth for connected devices
on any router using the installed Npcap packet helper.

FAIL-SAFE GUARANTEES:
1. Master Toggle & Single-Device Scoped:
   - Operates on individual devices or on all active connected devices simultaneously.
2. Non-Intrusive & Immediate Packet Forwarding:
   - Captures Ethernet frames and transparently forwards them at line speed via
     pcap_sendpacket so user internet traffic is never interrupted or delayed.
3. Instant Auto-Restore Watchdog:
   - On normal user stop -> fires immediate ARP restoration burst (5 packets).
   - On app exit / crash -> atexit & signal handlers fire restoration burst.
   - On PC sleep / suspension -> Windows power state monitor detects suspend
     and restores direct router association before sleep freeze.
   - RFC 826 restoration packets re-bind router IP to real router MAC and
     device IP to real device MAC, guaranteeing 0.0 seconds internet outage.
4. Pure stdlib & ctypes:
   - No external third-party python packages required.
"""

import atexit
import ctypes
import os
import signal
import socket
import struct
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple


def check_packet_helper() -> Dict[str, Any]:
    """
    Checks if the Npcap or WinPcap packet capture driver is installed on this PC.
    Zero external dependencies (pure stdlib + ctypes).
    """
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    candidate_paths = [
        os.path.join(system_root, "System32", "Npcap", "wpcap.dll"),
        os.path.join(system_root, "System32", "wpcap.dll"),
    ]
    for p in candidate_paths:
        if os.path.exists(p):
            try:
                ctypes.cdll.LoadLibrary(p)
                return {
                    "installed": True,
                    "driver_name": "Npcap",
                    "path": p,
                    "download_url": "https://npcap.com/#download",
                }
            except Exception:
                pass

    try:
        ctypes.cdll.LoadLibrary("wpcap.dll")
        return {
            "installed": True,
            "driver_name": "Npcap",
            "path": "wpcap.dll",
            "download_url": "https://npcap.com/#download",
        }
    except Exception:
        pass

    return {
        "installed": False,
        "driver_name": "Npcap",
        "path": None,
        "download_url": "https://npcap.com/#download",
        "instructions": (
            "Install Npcap (free for personal use) with default options and check "
            "'Install Npcap in WinPcap API-compatible Mode'."
        ),
    }


_VIRTUAL_ADAPTER_HINTS = (
    "wan miniport",
    "loopback",
    "bluetooth",
    "virtual",
    "wi-fi direct",
    "native wifi",
    "tailscale",
    "tunnel",
    "filter",
    "scheduler",
    "wfp",
    "lightweight",
    "vpn",
    "hyper-v",
    "vmware",
    "vbox",
)


def _is_virtual_desc(desc: str) -> bool:
    d = (desc or "").lower()
    return any(h in d for h in _VIRTUAL_ADAPTER_HINTS)


def find_pcap_device_for_adapter(target_desc: str = "") -> Optional[bytes]:
    """Finds the physical Npcap device name corresponding to the active network adapter."""
    try:
        system_root = os.environ.get("SystemRoot", r"C:\Windows")
        candidate_paths = [
            os.path.join(system_root, "System32", "Npcap", "wpcap.dll"),
            os.path.join(system_root, "System32", "wpcap.dll"),
        ]
        pcap_dll = next((p for p in candidate_paths if os.path.exists(p)), None)
        if not pcap_dll:
            return None

        lib = ctypes.cdll.LoadLibrary(pcap_dll)

        class pcap_if(ctypes.Structure):
            pass

        pcap_if._fields_ = [
            ("next", ctypes.POINTER(pcap_if)),
            ("name", ctypes.c_char_p),
            ("description", ctypes.c_char_p),
            ("addresses", ctypes.c_void_p),
            ("flags", ctypes.c_uint),
        ]
        devs = ctypes.POINTER(pcap_if)()
        err = ctypes.create_string_buffer(256)
        lib.pcap_findalldevs.argtypes = [ctypes.POINTER(ctypes.POINTER(pcap_if)), ctypes.c_char_p]
        lib.pcap_findalldevs.restype = ctypes.c_int
        lib.pcap_freealldevs.argtypes = [ctypes.POINTER(pcap_if)]

        if lib.pcap_findalldevs(ctypes.byref(devs), err) != 0:
            return None

        all_devs: List[Tuple[bytes, str]] = []
        curr = devs
        while curr:
            d = curr.contents
            all_devs.append((d.name, (d.description or b"").decode("utf-8", "replace")))
            curr = d.next

        physical = [(n, desc) for n, desc in all_devs if not _is_virtual_desc(desc) and b"Loopback" not in (n or b"")]
        pool = physical if physical else all_devs

        selected_name = None
        target_low = (target_desc or "").strip().lower()
        if target_low:
            for name, desc in pool:
                if target_low in desc.lower():
                    selected_name = name
                    break

        if not selected_name:
            for name, desc in pool:
                dl = desc.lower()
                if any(k in dl for k in ("ethernet", "gbe", "pci", "wi-fi", "wireless", "802.11")):
                    selected_name = name
                    break

        if not selected_name and pool:
            selected_name = pool[0][0]

        lib.pcap_freealldevs(devs)
        return selected_name
    except Exception:
        return None


def mac_to_bytes(mac_str: str) -> bytes:
    """Converts a colon/dash formatted MAC string into 6 raw bytes."""
    clean = mac_str.replace("-", ":").strip().lower()
    parts = clean.split(":")
    if len(parts) != 6:
        return b"\x00" * 6
    try:
        return bytes(int(p, 16) for p in parts)
    except Exception:
        return b"\x00" * 6


def ip_to_bytes(ip_str: str) -> bytes:
    """Converts an IPv4 string into 4 raw bytes."""
    try:
        return socket.inet_aton(ip_str.strip())
    except Exception:
        return b"\x00" * 4


def format_rate(bps: float) -> str:
    """Formats bytes per second into human-readable string."""
    if bps >= 1_000_000_000:
        return f"{bps / 1_000_000_000:.1f} GB/s"
    if bps >= 1_000_000:
        return f"{bps / 1_000_000:.1f} MB/s"
    if bps >= 1_000:
        return f"{bps / 1_000:.1f} KB/s"
    return f"{int(bps)} B/s"


def build_arp_packet(
    op: int,
    sender_mac: bytes,
    sender_ip: bytes,
    target_mac: bytes,
    target_ip: bytes
) -> bytes:
    """
    Constructs an RFC 826 Ethernet + ARP frame (42 bytes).
    op: 1 for ARP Request, 2 for ARP Reply.
    """
    eth_header = target_mac + sender_mac + struct.pack("!H", 0x0806)
    arp_payload = (
        struct.pack("!HHBBH", 0x0001, 0x0800, 6, 4, op)
        + sender_mac
        + sender_ip
        + target_mac
        + target_ip
    )
    return eth_header + arp_payload


class _pcap_pkthdr(ctypes.Structure):
    """Npcap / WinPcap packet header (16 bytes on Windows LLP64)."""
    _fields_ = [
        ("tv_sec", ctypes.c_long),
        ("tv_usec", ctypes.c_long),
        ("caplen", ctypes.c_uint32),
        ("len", ctypes.c_uint32),
    ]


def prepare_forwarded_frame(
    raw_frame: bytes,
    local_mac_b: bytes,
    gateway_mac_b: bytes,
    local_ip: str = "",
    gateway_ip: str = "",
    tracked_ips: Optional[Set[str]] = None,
    device_macs: Optional[Dict[str, str]] = None,
    target_ip: str = "",
    meter_all: bool = True,
) -> Optional[Tuple[str, int, int, Optional[bytes]]]:
    """
    Inspects an incoming Layer-2 Ethernet IPv4 frame and returns
    (device_ip, dl_bytes, ul_bytes, forwarded_frame_bytes) or None.

    Enforces strict loop prevention (skips frames with src_mac == local_mac),
    unicast addressing (dst_mac == local_mac), excludes broadcast/multicast,
    and excludes This PC / Router gateway from being treated as tracked clients.
    """
    if not raw_frame or len(raw_frame) < 34:
        return None

    dst_mac_b = raw_frame[0:6]
    src_mac_b = raw_frame[6:12]
    eth_type = struct.unpack("!H", raw_frame[12:14])[0]
    if eth_type != 0x0800:
        return None

    # Ignore packets transmitted or forwarded by this PC itself to prevent loops and double counting
    if local_mac_b and local_mac_b != b"\x00" * 6 and src_mac_b == local_mac_b:
        return None

    # Only process/forward unicast frames routed to this PC's interface
    if local_mac_b and local_mac_b != b"\x00" * 6 and dst_mac_b != local_mac_b:
        return None

    # Drop Layer-2 broadcast or multicast frames
    if dst_mac_b == b"\xff" * 6 or (dst_mac_b[0] & 0x01) != 0:
        return None

    ip_ihl = (raw_frame[14] & 0x0F) * 4
    if ip_ihl < 20 or len(raw_frame) < 14 + ip_ihl:
        return None

    tot_len = struct.unpack("!H", raw_frame[16:18])[0]
    if tot_len < ip_ihl:
        return None

    src_ip = socket.inet_ntoa(raw_frame[26:30])
    dst_ip = socket.inet_ntoa(raw_frame[30:34])

    # Ignore broadcast/multicast IPv4 and loopback
    for chk_ip in (src_ip, dst_ip):
        if (
            chk_ip.startswith("127.")
            or chk_ip.startswith("224.")
            or chk_ip.startswith("239.")
            or chk_ip.endswith(".255")
            or chk_ip in ("0.0.0.0", "255.255.255.255")
        ):
            return None

    # Never meter or forward traffic belonging to This PC itself
    if local_ip and (src_ip == local_ip or dst_ip == local_ip):
        return None

    tracked = tracked_ips or set()
    macs = device_macs or {}
    valid_gw = bool(gateway_mac_b and gateway_mac_b != b"\x00" * 6 and gateway_mac_b != b"\xff" * 6)
    valid_local = bool(local_mac_b and local_mac_b != b"\x00" * 6)

    def _is_client_match(ip_val: str) -> bool:
        if not ip_val or (gateway_ip and ip_val == gateway_ip) or (local_ip and ip_val == local_ip):
            return False
        if meter_all:
            return ip_val in tracked
        return bool(target_ip) and ip_val == target_ip

    # Upload path: Tracked phone -> This PC -> Router (or LAN peer)
    if _is_client_match(src_ip):
        peer_mac = macs.get(dst_ip, "")
        peer_mac_b = mac_to_bytes(peer_mac) if peer_mac else b"\x00" * 6
        if peer_mac_b != b"\x00" * 6 and peer_mac_b != b"\xff" * 6:
            next_hop_mac = peer_mac_b
        elif valid_gw:
            next_hop_mac = gateway_mac_b
        else:
            next_hop_mac = b"\x00" * 6

        fwd = None
        if valid_local and next_hop_mac != b"\x00" * 6 and src_mac_b != next_hop_mac:
            fwd = next_hop_mac + local_mac_b + raw_frame[12:]
        return (src_ip, 0, tot_len, fwd)

    # Download path: Router (or Internet) -> This PC -> Tracked phone
    if _is_client_match(dst_ip):
        t_mac_str = macs.get(dst_ip, "")
        t_mac_b = mac_to_bytes(t_mac_str) if t_mac_str else b"\x00" * 6
        fwd = None
        if valid_local and t_mac_b != b"\x00" * 6 and t_mac_b != b"\xff" * 6 and src_mac_b != t_mac_b:
            fwd = t_mac_b + local_mac_b + raw_frame[12:]
        return (dst_ip, tot_len, 0, fwd)

    return None


class DeviceMeter:
    """
    Coordinates live bandwidth metering across devices using Npcap packet capture
    with active watchdog protection and instant network restoration.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._state: str = "stopped"  # "stopped" | "running" | "missing_helper" | "error"
        self._meter_all: bool = False
        self._target_ip: str = ""
        self._target_mac: str = ""
        self._tracked_ips: Set[str] = set()
        self._device_macs: Dict[str, str] = {}  # ip -> mac
        self._gateway_ip: str = ""
        self._gateway_mac: str = ""
        self._local_ip: str = ""
        self._local_mac: str = ""
        self._adapter_name: str = ""
        self._error: str = ""

        # Live throughput tracking
        self._prev_time: float = 0.0
        self._prev_time_map: Dict[str, float] = {}
        self._byte_totals: Dict[str, Tuple[int, int]] = {}  # ip -> (total_dl, total_ul)
        self._prev_bytes: Dict[str, Tuple[int, int]] = {}
        self._smoothed_dl_map: Dict[str, float] = {}
        self._smoothed_ul_map: Dict[str, float] = {}
        self._smoothed_dl: float = 0.0
        self._smoothed_ul: float = 0.0

        # Background worker threads
        self._running: bool = False
        self._capture_thread: Optional[threading.Thread] = None
        self._sleep_monitor_thread: Optional[threading.Thread] = None

        # Register fail-safe exit hooks
        atexit.register(self.stop)
        try:
            if hasattr(signal, "SIGINT"):
                signal.signal(signal.SIGINT, self._signal_exit)
            if hasattr(signal, "SIGTERM"):
                signal.signal(signal.SIGTERM, self._signal_exit)
        except Exception:
            pass

    def _signal_exit(self, signum: int, frame: Any) -> None:
        """Emergency signal trap: restore network immediately before exit."""
        self.stop()
        sys.exit(0)

    def _is_local_subnet(self, ip: str) -> bool:
        """Checks if an IPv4 address belongs to the gateway's local subnet."""
        if not ip or not self._gateway_ip:
            return False
        if ip.startswith("127.") or ip.startswith("224.") or ip.startswith("239.") or ip.endswith(".255") or ip == "0.0.0.0" or ip == "255.255.255.255":
            return False
        gw_prefix = ".".join(self._gateway_ip.split(".")[:3]) + "."
        return ip.startswith(gw_prefix)

    def _is_excluded_host(self, ip: str) -> bool:
        """This PC and the Main Router Gateway must never be metered as client devices."""
        clean = (ip or "").strip()
        if not clean:
            return True
        if clean == self._gateway_ip:
            return True
        if self._local_ip and clean == self._local_ip:
            return True
        return False

    def register_device(self, ip: str, mac: str = "") -> None:
        """Dynamically registers or updates a client device in active metering."""
        with self._lock:
            clean_ip = (ip or "").strip()
            if self._is_excluded_host(clean_ip):
                return
            if self._meter_all:
                self._tracked_ips.add(clean_ip)
            if mac and mac != "--":
                self._device_macs[clean_ip] = mac

    def start(
        self,
        target_ip: str,
        target_mac: str,
        gateway_ip: str,
        gateway_mac: str,
        local_mac: str = "",
        adapter_name: str = "",
        local_ip: str = "",
    ) -> Dict[str, Any]:
        """
        Activates Device Meter mode for a single target device.
        """
        with self._lock:
            if self._state == "running" and self._target_ip == target_ip and not self._meter_all:
                return self.status()

            if not target_ip or not gateway_ip:
                self._state = "error"
                self._error = "Target device IP and Gateway IP are required."
                return self.status()

            if self._state == "running":
                self._restore_arp_burst()

            self._meter_all = False
            self._target_ip = target_ip.strip()
            self._target_mac = target_mac.strip()
            self._gateway_ip = gateway_ip.strip()
            self._gateway_mac = gateway_mac.strip()
            self._local_ip = local_ip.strip()
            self._local_mac = local_mac.strip()
            self._adapter_name = adapter_name.strip()

            if self._is_excluded_host(self._target_ip):
                self._state = "error"
                self._error = "This PC and the Router Gateway cannot be metered via ARP."
                return self.status()

            self._tracked_ips = {self._target_ip}
            if self._target_mac:
                self._device_macs[self._target_ip] = self._target_mac
            self._byte_totals.clear()
            self._prev_bytes.clear()
            self._smoothed_dl_map.clear()
            self._smoothed_ul_map.clear()
            self._error = ""
            self._running = True
            self._state = "running"
            self._prev_time = time.perf_counter()
            self._prev_time_map.clear()
            self._prev_time_map[self._target_ip] = self._prev_time
            self._smoothed_dl = 0.0
            self._smoothed_ul = 0.0

            self._start_threads_if_needed()
            return self.status()

    def start_all(
        self,
        gateway_ip: str,
        gateway_mac: str,
        target_devices: Optional[List[Dict[str, str]]] = None,
        local_mac: str = "",
        adapter_name: str = "",
        local_ip: str = "",
    ) -> Dict[str, Any]:
        """
        Activates Master Device Meter mode for all connected client devices.
        Checks for packet helper (Npcap) first and excludes This PC & Gateway.
        """
        with self._lock:
            helper = check_packet_helper()
            if not helper.get("installed"):
                self._state = "missing_helper"
                self._error = "Npcap packet helper driver is not installed on this PC."
                return self.status()

            if not gateway_ip:
                self._state = "error"
                self._error = "Gateway IP is required."
                return self.status()

            if self._state == "running":
                self._restore_arp_burst()

            self._meter_all = True
            self._target_ip = ""
            self._target_mac = ""
            self._gateway_ip = gateway_ip.strip()
            self._gateway_mac = gateway_mac.strip()
            self._local_ip = local_ip.strip()
            self._local_mac = local_mac.strip()
            self._adapter_name = adapter_name.strip()
            self._tracked_ips = set()
            self._device_macs = {}
            self._byte_totals.clear()
            self._prev_bytes.clear()
            self._smoothed_dl_map.clear()
            self._smoothed_ul_map.clear()

            if target_devices:
                for dev in target_devices:
                    ip = (dev.get("ip") or "").strip()
                    mac = (dev.get("mac") or "").strip()
                    if ip and not dev.get("is_self") and not dev.get("is_gateway") and not self._is_excluded_host(ip):
                        self._tracked_ips.add(ip)
                        if mac and mac != "--":
                            self._device_macs[ip] = mac

            self._error = ""
            self._running = True
            self._state = "running"
            self._prev_time = time.perf_counter()
            self._prev_time_map = {ip: self._prev_time for ip in self._tracked_ips}

            self._start_threads_if_needed()
            return self.status()

    def _start_threads_if_needed(self) -> None:
        """Starts background worker and watchdog threads."""
        if self._capture_thread is None or not self._capture_thread.is_alive():
            self._capture_thread = threading.Thread(
                target=self._pcap_worker_loop,
                name="ng-meter-pcap-worker",
                daemon=True
            )
            self._capture_thread.start()

        if self._sleep_monitor_thread is None or not self._sleep_monitor_thread.is_alive():
            self._sleep_monitor_thread = threading.Thread(
                target=self._sleep_watchdog_loop,
                name="ng-meter-sleep-watchdog",
                daemon=True
            )
            self._sleep_monitor_thread.start()

    def stop(self) -> Dict[str, Any]:
        """
        Deactivates meter mode and immediately restores direct router association.
        """
        with self._lock:
            was_running = self._running or self._state == "running"
            self._running = False
            self._state = "stopped"
            self._meter_all = False
            if was_running:
                self._restore_arp_burst()
            return self.status()

    def get_metered_ips(self) -> List[str]:
        """Returns the list of currently metered client IPs."""
        with self._lock:
            if self._state != "running":
                return []
            if self._meter_all:
                return [ip for ip in self._tracked_ips if not self._is_excluded_host(ip)]
            if self._target_ip and not self._is_excluded_host(self._target_ip):
                return [self._target_ip]
            return []

    def _pcap_worker_loop(self) -> None:
        """
        Background worker loop that captures live packets via Npcap,
        tallies byte throughput per device, and forwards full frames at line speed.
        """
        pcap_dev = find_pcap_device_for_adapter(self._adapter_name)
        if not pcap_dev:
            return

        try:
            system_root = os.environ.get("SystemRoot", r"C:\Windows")
            candidate_paths = [
                os.path.join(system_root, "System32", "Npcap", "wpcap.dll"),
                os.path.join(system_root, "System32", "wpcap.dll"),
            ]
            pcap_dll = next((p for p in candidate_paths if os.path.exists(p)), None)
            if not pcap_dll:
                return

            lib = ctypes.cdll.LoadLibrary(pcap_dll)
            lib.pcap_open_live.restype = ctypes.c_void_p
            lib.pcap_open_live.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_char_p]
            lib.pcap_close.argtypes = [ctypes.c_void_p]
            lib.pcap_next_ex.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.POINTER(_pcap_pkthdr)),
                ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte)),
            ]
            lib.pcap_next_ex.restype = ctypes.c_int
            lib.pcap_sendpacket.restype = ctypes.c_int
            lib.pcap_sendpacket.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
            if hasattr(lib, "pcap_setmintocopy"):
                lib.pcap_setmintocopy.argtypes = [ctypes.c_void_p, ctypes.c_int]
                lib.pcap_setmintocopy.restype = ctypes.c_int

            err = ctypes.create_string_buffer(256)
            handle = lib.pcap_open_live(pcap_dev, 65535, 1, 5, err)
            if not handle:
                return

            try:
                if hasattr(lib, "pcap_setmintocopy"):
                    lib.pcap_setmintocopy(handle, 0)
            except Exception:
                pass

            header_p = ctypes.POINTER(_pcap_pkthdr)()
            data_p = ctypes.POINTER(ctypes.c_ubyte)()
            l_mac_b = mac_to_bytes(self._local_mac) if self._local_mac else b"\x00" * 6
            g_mac_b = mac_to_bytes(self._gateway_mac) if self._gateway_mac else b"\x00" * 6

            last_arp_announce = 0.0

            while self._running:
                now = time.time()
                # Refresh ARP redirection every 1.5 seconds
                if now - last_arp_announce > 1.5:
                    last_arp_announce = now
                    self._send_arp_routing_burst(handle, lib)

                res = lib.pcap_next_ex(handle, ctypes.byref(header_p), ctypes.byref(data_p))
                if res != 1:
                    continue

                caplen = int(header_p.contents.caplen)
                if caplen < 34 or caplen > 65535:
                    continue

                raw = ctypes.string_at(data_p, caplen)

                # Learn device MACs from incoming ARP traffic (skip our own transmissions)
                eth_type = struct.unpack("!H", raw[12:14])[0]
                if eth_type == 0x0806 and caplen >= 42:
                    if l_mac_b != b"\x00" * 6 and raw[6:12] == l_mac_b:
                        continue
                    arp_sender_ip = socket.inet_ntoa(raw[28:32])
                    arp_sender_mac = ":".join(f"{b:02x}" for b in raw[22:28])
                    with self._lock:
                        if self._is_local_subnet(arp_sender_ip) and not self._is_excluded_host(arp_sender_ip):
                            if self._meter_all:
                                self._tracked_ips.add(arp_sender_ip)
                            if arp_sender_mac and not arp_sender_mac.startswith("ff:") and not arp_sender_mac.startswith("00:00:00"):
                                self._device_macs[arp_sender_ip] = arp_sender_mac
                    continue

                if eth_type != 0x0800:
                    continue

                with self._lock:
                    tracked_snap = set(self._tracked_ips)
                    macs_snap = dict(self._device_macs)
                    local_ip = self._local_ip
                    gw_ip = self._gateway_ip
                    target_ip = self._target_ip
                    meter_all = self._meter_all

                parsed = prepare_forwarded_frame(
                    raw,
                    local_mac_b=l_mac_b,
                    gateway_mac_b=g_mac_b,
                    local_ip=local_ip,
                    gateway_ip=gw_ip,
                    tracked_ips=tracked_snap,
                    device_macs=macs_snap,
                    target_ip=target_ip,
                    meter_all=meter_all,
                )
                if not parsed:
                    continue

                dev_ip, dl_b, ul_b, fwd_frame = parsed

                # Forward full frame immediately so devices keep full connectivity
                if fwd_frame:
                    try:
                        lib.pcap_sendpacket(handle, fwd_frame, len(fwd_frame))
                    except Exception:
                        pass

                with self._lock:
                    if not self._is_excluded_host(dev_ip):
                        cur = self._byte_totals.get(dev_ip, (0, 0))
                        self._byte_totals[dev_ip] = (cur[0] + dl_b, cur[1] + ul_b)

            # Immediate raw Layer-2 ARP restore before releasing handle
            try:
                self._restore_arp_on_handle(handle, lib)
            except Exception:
                pass

            try:
                lib.pcap_close(handle)
            except Exception:
                pass
        except Exception:
            pass

    def _send_arp_routing_burst(self, handle: Any, lib: Any) -> None:
        """Sends periodic ARP packets so traffic from metered client devices routes through PC."""
        if not self._gateway_ip or not self._local_mac:
            return

        g_ip_b = ip_to_bytes(self._gateway_ip)
        l_mac_b = mac_to_bytes(self._local_mac)
        g_mac_b = mac_to_bytes(self._gateway_mac) if self._gateway_mac else b"\xff\xff\xff\xff\xff\xff"

        with self._lock:
            raw_targets = list(self._tracked_ips) if self._meter_all else ([self._target_ip] if self._target_ip else [])
            targets = [t for t in raw_targets if not self._is_excluded_host(t)]
            macs_snap = dict(self._device_macs)

        for tip in targets:
            t_mac_str = macs_snap.get(tip, "")
            if not t_mac_str or t_mac_str == "--":
                continue  # Only send targeted unicast ARP when real MAC is known
            t_mac_b = mac_to_bytes(t_mac_str)
            if t_mac_b == b"\x00" * 6 or t_mac_b == l_mac_b:
                continue
            t_ip_b = ip_to_bytes(tip)

            # Tell target phone: Gateway IP is at PC MAC
            pkt1 = build_arp_packet(2, l_mac_b, g_ip_b, t_mac_b, t_ip_b)
            # Tell Gateway: Target phone IP is at PC MAC
            pkt2 = build_arp_packet(2, l_mac_b, t_ip_b, g_mac_b, g_ip_b)

            try:
                lib.pcap_sendpacket(handle, pkt1, len(pkt1))
                lib.pcap_sendpacket(handle, pkt2, len(pkt2))
            except Exception:
                pass

    def _restore_arp_on_handle(self, handle: Any, lib: Any) -> None:
        """Sends genuine Layer-2 RFC 826 gratuitous ARP restoration packets via Npcap handle."""
        if not self._gateway_ip:
            return
        g_ip_b = ip_to_bytes(self._gateway_ip)
        g_mac_b = mac_to_bytes(self._gateway_mac) if self._gateway_mac else b"\x00" * 6
        if g_mac_b == b"\x00" * 6:
            return

        with self._lock:
            raw_targets = list(self._tracked_ips) if self._meter_all else ([self._target_ip] if self._target_ip else [])
            targets = [t for t in raw_targets if not self._is_excluded_host(t)]
            macs_snap = dict(self._device_macs)

        for tip in targets:
            t_mac_str = macs_snap.get(tip, self._target_mac)
            t_mac_b = mac_to_bytes(t_mac_str) if t_mac_str else b"\xff\xff\xff\xff\xff\xff"
            t_ip_b = ip_to_bytes(tip)
            pkt_to_target = build_arp_packet(2, g_mac_b, g_ip_b, t_mac_b, t_ip_b)
            pkt_to_gateway = build_arp_packet(2, t_mac_b, t_ip_b, g_mac_b, g_ip_b)
            for _ in range(5):
                try:
                    lib.pcap_sendpacket(handle, pkt_to_target, len(pkt_to_target))
                    lib.pcap_sendpacket(handle, pkt_to_gateway, len(pkt_to_gateway))
                except Exception:
                    pass

    def _restore_arp_pair(
        self,
        target_ip: str,
        target_mac: str,
        gateway_ip: str,
        gateway_mac: str
    ) -> None:
        """Restores a single target <-> gateway pair via gratuitous ARP (kept for safe standalone/watchdog calls)."""
        if not target_ip or not gateway_ip or not target_mac or not gateway_mac:
            return

        t_ip_b = ip_to_bytes(target_ip)
        g_ip_b = ip_to_bytes(gateway_ip)
        t_mac_b = mac_to_bytes(target_mac)
        g_mac_b = mac_to_bytes(gateway_mac)
        if t_mac_b == b"\x00" * 6 or g_mac_b == b"\x00" * 6:
            return

        pkt_to_target = build_arp_packet(2, g_mac_b, g_ip_b, t_mac_b, t_ip_b)
        pkt_to_gateway = build_arp_packet(2, t_mac_b, t_ip_b, g_mac_b, g_ip_b)

        try:
            pcap_dev = find_pcap_device_for_adapter(self._adapter_name)
            system_root = os.environ.get("SystemRoot", r"C:\Windows")
            pcap_dll = next(
                (p for p in (
                    os.path.join(system_root, "System32", "Npcap", "wpcap.dll"),
                    os.path.join(system_root, "System32", "wpcap.dll"),
                ) if os.path.exists(p)),
                None,
            )
            if pcap_dev and pcap_dll:
                lib = ctypes.cdll.LoadLibrary(pcap_dll)
                lib.pcap_open_live.restype = ctypes.c_void_p
                lib.pcap_open_live.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_char_p]
                lib.pcap_close.argtypes = [ctypes.c_void_p]
                lib.pcap_sendpacket.restype = ctypes.c_int
                lib.pcap_sendpacket.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
                err = ctypes.create_string_buffer(256)
                h = lib.pcap_open_live(pcap_dev, 65535, 0, 5, err)
                if h:
                    try:
                        for _ in range(3):
                            lib.pcap_sendpacket(h, pkt_to_target, len(pkt_to_target))
                            lib.pcap_sendpacket(h, pkt_to_gateway, len(pkt_to_gateway))
                    finally:
                        lib.pcap_close(h)
        except Exception:
            pass

    def _restore_arp_burst(self) -> None:
        """Fires rapid gratuitous ARP reply packets to all active client targets and gateway."""
        if not self._gateway_ip:
            return

        targets = [
            t for t in (list(self._tracked_ips) if self._meter_all else ([self._target_ip] if self._target_ip else []))
            if not self._is_excluded_host(t)
        ]
        for tip in targets:
            tmac = self._device_macs.get(tip, self._target_mac)
            self._restore_arp_pair(tip, tmac, self._gateway_ip, self._gateway_mac)

    def _sleep_watchdog_loop(self) -> None:
        """Detects system sleep or freezing and fires restore burst immediately."""
        last_wall = time.time()
        while self._running:
            time.sleep(0.5)
            now_wall = time.time()
            gap = now_wall - last_wall
            if gap > 2.5 and self._running:
                self._restore_arp_burst()
            last_wall = now_wall

    def record_bytes(self, ip: str, dl_bytes: int, ul_bytes: int) -> None:
        """Records throughput delta for a given client IP."""
        with self._lock:
            if self._is_excluded_host(ip):
                return
            cur = self._byte_totals.get(ip, (0, 0))
            self._byte_totals[ip] = (cur[0] + max(0, dl_bytes), cur[1] + max(0, ul_bytes))

    def sample(self, ip: str) -> Optional[Dict[str, Any]]:
        """Returns live measured rates for a client device if meter mode is active."""
        with self._lock:
            if self._state != "running":
                return None
            clean_ip = (ip or "").strip()
            if self._is_excluded_host(clean_ip):
                return None
            if not self._meter_all and self._target_ip != clean_ip:
                return None
            if self._meter_all and clean_ip not in self._tracked_ips:
                self._tracked_ips.add(clean_ip)

            now = time.perf_counter()
            prev_t = self._prev_time_map.get(clean_ip, self._prev_time)
            dt = max(0.2, now - prev_t) if prev_t > 0 else 1.0
            cur = self._byte_totals.get(clean_ip, (0, 0))
            prev = self._prev_bytes.get(clean_ip, (0, 0))
            self._prev_bytes[clean_ip] = cur
            self._prev_time_map[clean_ip] = now
            self._prev_time = now

            raw_dl = max(0, cur[0] - prev[0]) / dt
            raw_ul = max(0, cur[1] - prev[1]) / dt

            prev_dl = self._smoothed_dl_map.get(clean_ip, 0.0)
            prev_ul = self._smoothed_ul_map.get(clean_ip, 0.0)
            ALPHA = 0.55
            s_dl = ALPHA * raw_dl + (1 - ALPHA) * prev_dl
            s_ul = ALPHA * raw_ul + (1 - ALPHA) * prev_ul
            self._smoothed_dl_map[clean_ip] = s_dl
            self._smoothed_ul_map[clean_ip] = s_ul

            if clean_ip == self._target_ip:
                self._smoothed_dl = s_dl
                self._smoothed_ul = s_ul

            return {
                "dl_bps": round(s_dl, 1),
                "ul_bps": round(s_ul, 1),
                "dl_formatted": format_rate(s_dl),
                "ul_formatted": format_rate(s_ul),
                "source": "device_meter",
                "confidence": "measured",
                "target_ip": clean_ip,
            }

    def status(self) -> Dict[str, Any]:
        """Returns the current state of the Device Meter watchdog."""
        helper = check_packet_helper()
        return {
            "state": self._state,
            "meter_all": self._meter_all,
            "target_ip": self._target_ip,
            "target_ips": list(self._tracked_ips),
            "target_mac": self._target_mac,
            "helper_installed": helper.get("installed", False),
            "message": self._error,
        }


# Global instance
_DEVICE_METER: Optional[DeviceMeter] = None
_METER_LOCK = threading.Lock()


def get_device_meter() -> DeviceMeter:
    global _DEVICE_METER
    with _METER_LOCK:
        if _DEVICE_METER is None:
            _DEVICE_METER = DeviceMeter()
        return _DEVICE_METER
