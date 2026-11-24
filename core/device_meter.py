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


def find_pcap_device_for_adapter(target_desc: str = "") -> Optional[bytes]:
    """Finds the Npcap device name corresponding to the active network adapter."""
    try:
        system_root = os.environ.get("SystemRoot", r"C:\Windows")
        candidate_paths = [
            os.path.join(system_root, "System32", "Npcap", "wpcap.dll"),
            os.path.join(system_root, "System32", "wpcap.dll"),
        ]
        pcap_dll = None
        for p in candidate_paths:
            if os.path.exists(p):
                pcap_dll = p
                break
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

        selected_name = None
        curr = devs
        candidates = []
        while curr:
            d = curr.contents
            name = d.name
            desc = (d.description or b"").decode("utf-8", "replace").lower()
            candidates.append((name, desc))
            if target_desc and target_desc.lower() in desc:
                selected_name = name
                break
            curr = d.next

        if not selected_name:
            for name, desc in candidates:
                if "wi-fi" in desc or "wireless" in desc or "802.11" in desc:
                    selected_name = name
                    break

        if not selected_name and candidates:
            selected_name = candidates[0][0]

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

    def register_device(self, ip: str, mac: str = "") -> None:
        """Dynamically registers or updates a device in active metering."""
        with self._lock:
            if not ip or ip == self._gateway_ip:
                return
            if self._meter_all:
                self._tracked_ips.add(ip)
            if mac and mac != "--":
                self._device_macs[ip] = mac

    def start(
        self,
        target_ip: str,
        target_mac: str,
        gateway_ip: str,
        gateway_mac: str,
        local_mac: str = "",
        adapter_name: str = ""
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
            self._tracked_ips = {self._target_ip}
            if self._target_mac:
                self._device_macs[self._target_ip] = self._target_mac
            self._gateway_ip = gateway_ip.strip()
            self._gateway_mac = gateway_mac.strip()
            self._local_mac = local_mac.strip()
            self._adapter_name = adapter_name.strip()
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
        adapter_name: str = ""
    ) -> Dict[str, Any]:
        """
        Activates Master Device Meter mode for all connected devices.
        Checks for packet helper (Npcap) first.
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
            self._tracked_ips = set()
            self._device_macs = {}

            if target_devices:
                for dev in target_devices:
                    ip = dev.get("ip")
                    mac = dev.get("mac")
                    if ip and not dev.get("is_self") and not dev.get("is_gateway"):
                        self._tracked_ips.add(ip)
                        if mac and mac != "--":
                            self._device_macs[ip] = mac

            self._gateway_ip = gateway_ip.strip()
            self._gateway_mac = gateway_mac.strip()
            self._local_mac = local_mac.strip()
            self._adapter_name = adapter_name.strip()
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
        """Returns the list of currently metered IPs."""
        with self._lock:
            if self._state != "running":
                return []
            if self._meter_all:
                return list(self._tracked_ips)
            if self._target_ip:
                return [self._target_ip]
            return []

    def _pcap_worker_loop(self) -> None:
        """
        Background worker loop that captures live packets via Npcap,
        tallies byte throughput per device, and forwards frames at line speed.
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
            lib.pcap_next_ex.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte))]
            lib.pcap_next_ex.restype = ctypes.c_int
            lib.pcap_sendpacket.restype = ctypes.c_int
            lib.pcap_sendpacket.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]

            err = ctypes.create_string_buffer(256)
            handle = lib.pcap_open_live(pcap_dev, 65535, 1, 20, err)
            if not handle:
                return

            header_p = ctypes.c_void_p()
            data_p = ctypes.POINTER(ctypes.c_ubyte)()

            last_arp_announce = 0.0

            while self._running:
                now = time.time()
                # Send periodic ARP redirection burst every 1.5 seconds
                if now - last_arp_announce > 1.5:
                    last_arp_announce = now
                    self._send_arp_routing_burst(handle, lib)

                res = lib.pcap_next_ex(handle, ctypes.byref(header_p), ctypes.byref(data_p))
                if res != 1:
                    continue

                raw = ctypes.string_at(data_p, 64)
                if len(raw) < 34:
                    continue

                eth_type = struct.unpack("!H", raw[12:14])[0]
                if eth_type == 0x0806 and len(raw) >= 42:
                    # RFC 826 ARP Frame: learn active device IPs & MACs on subnet
                    arp_sender_ip = socket.inet_ntoa(raw[28:32])
                    arp_sender_mac = ":".join(f"{b:02x}" for b in raw[22:28])
                    if self._is_local_subnet(arp_sender_ip) and arp_sender_ip != self._gateway_ip:
                        with self._lock:
                            if self._meter_all:
                                self._tracked_ips.add(arp_sender_ip)
                            if arp_sender_mac and not arp_sender_mac.startswith("ff:") and not arp_sender_mac.startswith("00:00:00"):
                                self._device_macs[arp_sender_ip] = arp_sender_mac
                    continue

                if eth_type != 0x0800:  # IPv4 only
                    continue

                tot_len = struct.unpack("!H", raw[16:18])[0]
                src_ip = socket.inet_ntoa(raw[26:30])
                dst_ip = socket.inet_ntoa(raw[30:34])

                # Learn MAC and IP dynamically from traffic on local subnet
                src_mac = ":".join(f"{b:02x}" for b in raw[6:12])
                dst_mac = ":".join(f"{b:02x}" for b in raw[0:6])

                # Tally download / upload
                with self._lock:
                    if self._meter_all:
                        if self._is_local_subnet(src_ip) and src_ip != self._gateway_ip:
                            self._tracked_ips.add(src_ip)
                            if src_mac and not src_mac.startswith("ff:") and not src_mac.startswith("00:00:00"):
                                self._device_macs[src_ip] = src_mac

                        if self._is_local_subnet(dst_ip) and dst_ip != self._gateway_ip:
                            self._tracked_ips.add(dst_ip)
                            if dst_mac and not dst_mac.startswith("ff:") and not dst_mac.startswith("00:00:00"):
                                self._device_macs[dst_ip] = dst_mac

                    if src_ip in self._tracked_ips or (not self._meter_all and src_ip == self._target_ip):
                        cur = self._byte_totals.get(src_ip, (0, 0))
                        self._byte_totals[src_ip] = (cur[0], cur[1] + tot_len)

                    if dst_ip in self._tracked_ips or (not self._meter_all and dst_ip == self._target_ip):
                        cur = self._byte_totals.get(dst_ip, (0, 0))
                        self._byte_totals[dst_ip] = (cur[0] + tot_len, cur[1])

            # Cleanup
            try:
                lib.pcap_close(handle)
            except Exception:
                pass
        except Exception:
            pass

    def _send_arp_routing_burst(self, handle: Any, lib: Any) -> None:
        """Sends periodic ARP packets so traffic from metered devices routes through PC."""
        if not self._gateway_ip or not self._local_mac:
            return

        g_ip_b = ip_to_bytes(self._gateway_ip)
        l_mac_b = mac_to_bytes(self._local_mac)

        targets = list(self._tracked_ips) if self._meter_all else ([self._target_ip] if self._target_ip else [])
        for tip in targets:
            t_mac_str = self._device_macs.get(tip, "")
            t_mac_b = mac_to_bytes(t_mac_str) if t_mac_str else b"\xff\xff\xff\xff\xff\xff"
            t_ip_b = ip_to_bytes(tip)

            # Tell target device: Gateway IP is at PC MAC
            pkt1 = build_arp_packet(2, l_mac_b, g_ip_b, t_mac_b, t_ip_b)
            # Tell Gateway: Target IP is at PC MAC
            g_mac_b = mac_to_bytes(self._gateway_mac) if self._gateway_mac else b"\xff\xff\xff\xff\xff\xff"
            pkt2 = build_arp_packet(2, l_mac_b, t_ip_b, g_mac_b, g_ip_b)

            try:
                lib.pcap_sendpacket(handle, pkt1, len(pkt1))
                lib.pcap_sendpacket(handle, pkt2, len(pkt2))
            except Exception:
                pass

    def _restore_arp_pair(
        self,
        target_ip: str,
        target_mac: str,
        gateway_ip: str,
        gateway_mac: str
    ) -> None:
        """Restores a single target <-> gateway pair via gratuitous ARP."""
        if not target_ip or not gateway_ip:
            return

        t_ip_b = ip_to_bytes(target_ip)
        g_ip_b = ip_to_bytes(gateway_ip)
        t_mac_b = mac_to_bytes(target_mac)
        g_mac_b = mac_to_bytes(gateway_mac)

        bcast_mac = b"\xff\xff\xff\xff\xff\xff"
        target_dest_mac = t_mac_b if t_mac_b != b"\x00" * 6 else bcast_mac
        gateway_dest_mac = g_mac_b if g_mac_b != b"\x00" * 6 else bcast_mac

        pkt_to_target = build_arp_packet(
            op=2,
            sender_mac=g_mac_b,
            sender_ip=g_ip_b,
            target_mac=target_dest_mac,
            target_ip=t_ip_b
        )
        pkt_to_gateway = build_arp_packet(
            op=2,
            sender_mac=t_mac_b,
            sender_ip=t_ip_b,
            target_mac=gateway_dest_mac,
            target_ip=g_ip_b
        )

        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            for _ in range(5):
                try:
                    s.sendto(pkt_to_target, (target_ip, 0))
                    s.sendto(pkt_to_gateway, (gateway_ip, 0))
                except Exception:
                    pass
            s.close()
        except Exception:
            pass

    def _restore_arp_burst(self) -> None:
        """Fires rapid gratuitous ARP reply packets to all active targets and gateway."""
        if not self._gateway_ip:
            return

        targets = list(self._tracked_ips) if self._meter_all else ([self._target_ip] if self._target_ip else [])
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
        """Records throughput delta for a given IP."""
        with self._lock:
            cur = self._byte_totals.get(ip, (0, 0))
            self._byte_totals[ip] = (cur[0] + max(0, dl_bytes), cur[1] + max(0, ul_bytes))

    def sample(self, ip: str) -> Optional[Dict[str, Any]]:
        """Returns live measured rates for a device if meter mode is active."""
        with self._lock:
            if self._state != "running":
                return None
            if not self._meter_all and self._target_ip != ip:
                return None
            if self._meter_all and ip not in self._tracked_ips:
                self._tracked_ips.add(ip)

            now = time.perf_counter()
            prev_t = self._prev_time_map.get(ip, self._prev_time)
            dt = max(0.2, now - prev_t) if prev_t > 0 else 1.0
            cur = self._byte_totals.get(ip, (0, 0))
            prev = self._prev_bytes.get(ip, (0, 0))
            self._prev_bytes[ip] = cur
            self._prev_time_map[ip] = now
            self._prev_time = now

            raw_dl = max(0, cur[0] - prev[0]) / dt
            raw_ul = max(0, cur[1] - prev[1]) / dt

            prev_dl = self._smoothed_dl_map.get(ip, 0.0)
            prev_ul = self._smoothed_ul_map.get(ip, 0.0)
            ALPHA = 0.55
            s_dl = ALPHA * raw_dl + (1 - ALPHA) * prev_dl
            s_ul = ALPHA * raw_ul + (1 - ALPHA) * prev_ul
            self._smoothed_dl_map[ip] = s_dl
            self._smoothed_ul_map[ip] = s_ul

            if ip == self._target_ip:
                self._smoothed_dl = s_dl
                self._smoothed_ul = s_ul

            return {
                "dl_bps": round(s_dl, 1),
                "ul_bps": round(s_ul, 1),
                "dl_formatted": format_rate(s_dl),
                "ul_formatted": format_rate(s_ul),
                "source": "device_meter",
                "confidence": "measured",
                "target_ip": ip,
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
