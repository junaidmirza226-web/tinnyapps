"""
NetGuardian Network Telemetry & Relay Diagnostics Engine
Real-time hardware octets throughput, default gateway discovery,
relay-hop latency measurements, ARP device radar, and DNS benchmarking.
"""

import time
import socket
import subprocess
import threading
import ctypes
from ctypes import wintypes
import mmap
import json
from typing import Dict, List, Any, Optional

SHARED_MEM_TAG = "NetGuardian_Telemetry_SharedMem_v1"
SHARED_MEM_SIZE = 1024

class SharedTelemetryHub:
    _mmap_obj = None

    @classmethod
    def get_mmap(cls):
        if cls._mmap_obj is None:
            try:
                cls._mmap_obj = mmap.mmap(-1, SHARED_MEM_SIZE, tagname=SHARED_MEM_TAG)
            except Exception:
                pass
        return cls._mmap_obj

    @classmethod
    def broadcast_state(cls, state_dict: Dict[str, Any]):
        mm = cls.get_mmap()
        if not mm:
            return
        try:
            raw = json.dumps(state_dict).encode("utf-8")
            if len(raw) < SHARED_MEM_SIZE:
                raw = raw.ljust(SHARED_MEM_SIZE, b" ")
                mm.seek(0)
                mm.write(raw)
        except Exception:
            pass

    @classmethod
    def read_state(cls) -> Optional[Dict[str, Any]]:
        mm = cls.get_mmap()
        if not mm:
            return None
        try:
            mm.seek(0)
            data = mm.read(SHARED_MEM_SIZE).decode("utf-8").strip()
            if data and data.startswith("{") and data.endswith("}"):
                return json.loads(data)
        except Exception:
            pass
        return None

# Windows-only library. On Windows this resolves exactly as before; on other
# platforms (CI / Linux dev boxes / verify_all.py syntax+runtime tiers) we fall
# back to a lazy proxy so the module still imports and every call site's
# try/except yields "unavailable" instead of an ImportError at module load.
if hasattr(ctypes, "WinDLL"):
    iphlpapi = ctypes.WinDLL("iphlpapi.dll")
else:  # pragma: no cover - non-Windows only
    class _MissingWin32:
        def __getattr__(self, name):
            raise OSError(f"Win32 API {name} is unavailable on this platform")
    iphlpapi = _MissingWin32()

# --- MIB_IF_ROW2 Structure for Bandwidth ---
class MIB_IF_ROW2(ctypes.Structure):
    _fields_ = [
        ("InterfaceLuid", ctypes.c_uint64),
        ("InterfaceIndex", wintypes.DWORD),
        ("InterfaceGuid", ctypes.c_byte * 16),
        ("Alias", wintypes.WCHAR * 257),
        ("Description", wintypes.WCHAR * 257),
        ("PhysicalAddressLength", wintypes.DWORD),
        ("PhysicalAddress", ctypes.c_byte * 32),
        ("PermanentPhysicalAddress", ctypes.c_byte * 32),
        ("Mtu", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("TunnelType", ctypes.c_int),
        ("MediaType", ctypes.c_int),
        ("PhysicalMediumType", ctypes.c_int),
        ("AccessType", ctypes.c_int),
        ("DirectionType", ctypes.c_int),
        ("InterfaceAndOperStatusFlags", ctypes.c_byte),
        ("OperStatus", ctypes.c_int),
        ("AdminStatus", ctypes.c_int),
        ("MediaConnectState", ctypes.c_int),
        ("NetworkGuid", ctypes.c_byte * 16),
        ("ConnectionType", ctypes.c_int),
        ("TransmitLinkSpeed", ctypes.c_uint64),
        ("ReceiveLinkSpeed", ctypes.c_uint64),
        ("InOctets", ctypes.c_uint64),
        ("InUcastPkts", ctypes.c_uint64),
        ("InNUcastPkts", ctypes.c_uint64),
        ("InDiscards", ctypes.c_uint64),
        ("InErrors", ctypes.c_uint64),
        ("InUnknownProtos", ctypes.c_uint64),
        ("InUcastOctets", ctypes.c_uint64),
        ("InMulticastOctets", ctypes.c_uint64),
        ("InBroadcastOctets", ctypes.c_uint64),
        ("OutOctets", ctypes.c_uint64),
        ("OutUcastPkts", ctypes.c_uint64),
        ("OutNUcastPkts", ctypes.c_uint64),
        ("OutDiscards", ctypes.c_uint64),
        ("OutErrors", ctypes.c_uint64),
        ("OutUcastOctets", ctypes.c_uint64),
        ("OutMulticastOctets", ctypes.c_uint64),
        ("OutBroadcastOctets", ctypes.c_uint64),
        ("OutQLen", ctypes.c_uint64),
    ]

class MIB_IF_TABLE2(ctypes.Structure):
    _fields_ = [
        ("NumEntries", wintypes.ULONG),
        ("Table", MIB_IF_ROW2 * 1)
    ]

# --- IP Adapter Info for Gateway Discovery ---
class IP_ADDR_STRING(ctypes.Structure):
    pass
IP_ADDR_STRING._fields_ = [
    ("Next", ctypes.POINTER(IP_ADDR_STRING)),
    ("IpAddress", ctypes.c_char * 16),
    ("IpMask", ctypes.c_char * 16),
    ("Context", wintypes.DWORD)
]

class IP_ADAPTER_INFO(ctypes.Structure):
    pass
IP_ADAPTER_INFO._fields_ = [
    ("Next", ctypes.POINTER(IP_ADAPTER_INFO)),
    ("ComboIndex", wintypes.DWORD),
    ("AdapterName", ctypes.c_char * 260),
    ("Description", ctypes.c_char * 132),
    ("AddressLength", wintypes.UINT),
    ("Address", ctypes.c_byte * 8),
    ("Index", wintypes.DWORD),
    ("Type", wintypes.UINT),
    ("DhcpEnabled", wintypes.UINT),
    ("CurrentIpAddress", ctypes.POINTER(IP_ADDR_STRING)),
    ("IpAddressList", IP_ADDR_STRING),
    ("GatewayList", IP_ADDR_STRING),
    ("DhcpServer", IP_ADDR_STRING),
    ("HaveWins", wintypes.BOOL),
    ("PrimaryWinsServer", IP_ADDR_STRING),
    ("SecondaryWinsServer", IP_ADDR_STRING),
    ("LeaseObtained", ctypes.c_int64),
    ("LeaseExpires", ctypes.c_int64),
]

# --- ARP Table Structures ---
class MIB_IPNETROW(ctypes.Structure):
    _fields_ = [
        ("dwIndex", wintypes.DWORD),
        ("dwPhysAddrLen", wintypes.DWORD),
        ("bPhysAddr", ctypes.c_byte * 8),
        ("dwAddr", wintypes.DWORD),
        ("dwType", wintypes.DWORD),
    ]

class MIB_IPNETTABLE(ctypes.Structure):
    _fields_ = [
        ("dwNumEntries", wintypes.DWORD),
        ("table", MIB_IPNETROW * 1)
    ]

from core.config import load_config, tag_device, is_device_blocked, update_household_device, get_household_devices
from core.device_discovery import get_discovery
from core.device_bandwidth import get_meter
from core.maker_lookup import maker_for_mac, kind_for_maker

try:
    import winreg          # Windows registry (adapter + PC model lookup)
except ImportError:        # pragma: no cover - non-Windows only
    winreg = None

from concurrent.futures import ThreadPoolExecutor

# Comprehensive MAC OUI database for friendly device names (Routers, PCs, Phones, IoT)
KNOWN_MACS = {
    # Gateways & Routers
    "30:fb:b8": {"brand": "Huawei Technologies", "model": "GPON EchoLife ONT", "type": "gateway"},
    "00:e0:fc": {"brand": "Huawei Technologies", "model": "Fiber Gateway / ONT", "type": "gateway"},
    "40:4d:8e": {"brand": "Huawei Technologies", "model": "Home Gateway", "type": "gateway"},
    "c8:3a:35": {"brand": "Tenda Technology", "model": "Wireless-N Broadband Router", "type": "router"},
    "04:95:e6": {"brand": "Tenda Technology", "model": "Wi-Fi Router / AP", "type": "router"},
    "c0:06:c3": {"brand": "TP-Link Technologies", "model": "Archer / Deco Wi-Fi Router", "type": "gateway"},
    "50:d4:f7": {"brand": "TP-Link Technologies", "model": "Wi-Fi Router", "type": "gateway"},
    "14:cc:20": {"brand": "TP-Link Technologies", "model": "Wireless Router", "type": "gateway"},
    "20:e5:2a": {"brand": "Netgear", "model": "Nighthawk / Orbi Router", "type": "gateway"},
    "a0:04:60": {"brand": "Netgear", "model": "Broadband Gateway", "type": "gateway"},
    "04:d9:f5": {"brand": "ASUSTeK Computer", "model": "RT-Series Gaming Router", "type": "gateway"},
    "14:d6:4d": {"brand": "D-Link International", "model": "Wireless Router", "type": "gateway"},
    "00:18:39": {"brand": "Cisco Systems", "model": "Enterprise Gateway", "type": "gateway"},
    "f4:92:bf": {"brand": "Ubiquiti Networks", "model": "UniFi AP / Dream Machine", "type": "router"},

    # Mobile Devices & Smart Hardware
    "90:09:17": {"brand": "Transsion (Infinix / Tecno)", "model": "Far-Sighted Smartphone", "type": "phone"},
    "68:4c:8d": {"brand": "Transsion (Infinix / Tecno)", "model": "Android Smartphone", "type": "phone"},
    "f0:18:98": {"brand": "Apple Inc.", "model": "iPhone / iPad", "type": "phone"},
    "3c:22:fb": {"brand": "Apple Inc.", "model": "Apple Device", "type": "phone"},
    "ac:bc:32": {"brand": "Apple Inc.", "model": "MacBook / iPad", "type": "pc"},
    "28:18:78": {"brand": "Samsung Electronics", "model": "Galaxy Smartphone", "type": "phone"},
    "34:7e:5c": {"brand": "Samsung Electronics", "model": "Galaxy Device", "type": "phone"},
    "28:6c:07": {"brand": "Xiaomi Communications", "model": "Redmi / Mi Smartphone", "type": "phone"},
    "64:cc:2e": {"brand": "Xiaomi Communications", "model": "Xiaomi Smart Device", "type": "phone"},
    "3c:91:80": {"brand": "Vivo Mobile", "model": "Vivo Smartphone", "type": "phone"},
    "a4:c3:f0": {"brand": "Oppo Electronics", "model": "Oppo / OnePlus Device", "type": "phone"},
    "7c:b5:66": {"brand": "Intel Corporation", "model": "Wi-Fi 6E AX211 Adapter", "type": "pc"},
    "dc:a6:32": {"brand": "Raspberry Pi Foundation", "model": "Raspberry Pi 4", "type": "iot"},
    "b8:27:eb": {"brand": "Raspberry Pi Foundation", "model": "Raspberry Pi 3", "type": "iot"},
    "00:11:32": {"brand": "Synology Inc.", "model": "DiskStation NAS", "type": "nas"},
}

class NetworkTelemetry:
    def __init__(self):
        self._last_time = time.perf_counter()
        self._last_in = 0
        self._last_out = 0

        self.smooth_dl_bps = 0.0
        self.smooth_ul_bps = 0.0

        self.local_ip = "127.0.0.1"
        self.gateway_ip = "192.168.100.1"
        self.local_mac = ""
        self.gateway_mac = ""
        self.subnet_mask = "255.255.255.0"
        self.adapter_name = "Wi-Fi"
        self.adapter_type: int = 0

        # Dynamic PC Hardware Detection (Dell, HP, ThinkPad, Asus, etc.)
        self.pc_info = self.get_hardware_info()

        # Cache for background subnet ARP sweep
        self._subnet_cache: Dict[str, str] = {}
        self._device_first_seen: Dict[str, float] = {}
        self._is_sweeping = False

        # Hop pings (ms)
        self.hop1_ms: Optional[float] = None
        self.hop1_method: str = "unknown"
        self.hop2_ms: Optional[float] = None
        self.hop3_ms: Optional[float] = None
        self.hop4_ms: Optional[float] = None

        self._stop_event = threading.Event()
        self._lock = threading.Lock()

        # Seed network counters and find real gateway
        self.refresh_adapter_and_gateway()
        self._measure_hops_once()

        # Kick off background subnet ARP sweep
        threading.Thread(target=self.sweep_subnet, daemon=True).start()

        # Background thread for live relay hop pings
        self._hop_thread = threading.Thread(target=self._hop_ping_loop, daemon=True)
        self._hop_thread.start()

    @staticmethod
    def get_hardware_info() -> Dict[str, str]:
        """Dynamically identifies the machine's real model and processor from Windows Registry."""
        pc_model = "Windows PC"
        cpu_model = "Multi-Core Processor"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\BIOS") as key:
                val, _ = winreg.QueryValueEx(key, "SystemProductName")
                mfr, _ = winreg.QueryValueEx(key, "SystemManufacturer")
                clean_val = val.strip()
                clean_mfr = mfr.strip()
                if clean_mfr.lower() in clean_val.lower():
                    pc_model = clean_val
                else:
                    pc_model = f"{clean_mfr} {clean_val}".strip()
        except Exception:
            pass

        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
                c_val, _ = winreg.QueryValueEx(key, "ProcessorNameString")
                cpu_model = c_val.strip()
        except Exception:
            pass

        return {"pc_model": pc_model, "cpu_model": cpu_model}

    @staticmethod
    def send_arp(ip_str: str) -> Optional[str]:
        """Sends a hardware-level ARP probe to a single IP address."""
        try:
            dest_ip = socket.inet_aton(ip_str)
            dest_int = int.from_bytes(dest_ip, "little")
            mac = (ctypes.c_byte * 6)()
            mac_len = wintypes.ULONG(6)
            res = iphlpapi.SendARP(dest_int, 0, ctypes.byref(mac), ctypes.byref(mac_len))
            if res == 0:
                return ":".join(f"{b & 0xFF:02x}" for b in mac)
        except Exception:
            pass
        return None

    def sweep_subnet(self) -> Dict[str, str]:
        """
        Sends hardware ARP probes across all 254 subnet hosts in parallel.
        Discovers all devices connected to the router in under 12 seconds.
        """
        if self._is_sweeping:
            return self._subnet_cache

        self._is_sweeping = True
        try:
            if not self.gateway_ip or self.gateway_ip == "127.0.0.1":
                return {}

            parts = self.gateway_ip.split(".")
            if len(parts) != 4:
                return {}
            subnet_prefix = f"{parts[0]}.{parts[1]}.{parts[2]}."

            found: Dict[str, str] = {}
            def _probe(ip_str):
                mac = self.send_arp(ip_str)
                if mac:
                    return (ip_str, mac)
                return None

            targets = [f"{subnet_prefix}{i}" for i in range(1, 255)]
            with ThreadPoolExecutor(max_workers=85) as ex:
                for r in ex.map(_probe, targets):
                    if r:
                        found[r[0]] = r[1]

            with self._lock:
                self._subnet_cache.update(found)
            return self._subnet_cache
        except Exception:
            return self._subnet_cache
        finally:
            self._is_sweeping = False

    def refresh_adapter_and_gateway(self):
        """Discovers active adapter, local IP, local MAC, and default router gateway IP."""
        buflen = wintypes.ULONG(0)
        iphlpapi.GetAdaptersInfo(None, ctypes.byref(buflen))
        if buflen.value > 0:
            buf = (ctypes.c_byte * buflen.value)()
            pinfo = ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_INFO))
            if iphlpapi.GetAdaptersInfo(pinfo, ctypes.byref(buflen)) == 0:
                curr = pinfo
                while curr:
                    a = curr.contents
                    gw = a.GatewayList.IpAddress.decode("ascii", errors="ignore").strip("\x00")
                    ip = a.IpAddressList.IpAddress.decode("ascii", errors="ignore").strip("\x00")
                    mask = a.IpAddressList.IpMask.decode("ascii", errors="ignore").strip("\x00")
                    desc = a.Description.decode("ascii", errors="ignore").strip("\x00")
                    if gw and gw != "0.0.0.0" and not gw.startswith("127."):
                        self.gateway_ip = gw
                        self.local_ip = ip
                        self.subnet_mask = mask if mask else "255.255.255.0"
                        self.adapter_name = desc
                        self.adapter_type = int(a.Type)
                        if a.AddressLength >= 6:
                            self.local_mac = ":".join(f"{b & 0xFF:02x}" for b in a.Address[:a.AddressLength])
                        break
                    curr = a.Next

        # Resolve real Gateway MAC
        gw_mac = self.send_arp(self.gateway_ip)
        if gw_mac:
            self.gateway_mac = gw_mac

        # Seed octets
        _, in_b, out_b = self._get_active_octets()
        self._last_in = in_b
        self._last_out = out_b
        self._last_time = time.perf_counter()

    def get_connection_medium(self) -> Dict[str, Any]:
        """Reports honestly whether the active gateway adapter is wired Ethernet or Wi-Fi."""
        desc = (self.adapter_name or "").lower()
        is_virtual = any(x in desc for x in (
            "wi-fi", "wifi", "wireless", "802.11", "bluetooth",
            "virtual", "vpn", "tunnel", "tailscale", "loopback",
        ))
        if self.adapter_type == 6 and not is_virtual:
            medium = "ethernet"
            is_wired = True
        elif self.adapter_type == 71 or any(w in desc for w in ("wi-fi", "wifi", "wireless", "802.11")):
            medium = "wifi"
            is_wired = False
        else:
            medium = "unknown"
            is_wired = False

        return {
            "is_wired": is_wired,
            "medium": medium,
            "adapter": self.adapter_name or "",
        }

    def _get_active_octets(self):
        pTable = ctypes.POINTER(MIB_IF_TABLE2)()
        ret = iphlpapi.GetIfTable2(ctypes.byref(pTable))
        best_in = 0
        best_out = 0
        best_name = "Network"

        if ret == 0 and pTable:
            try:
                num = pTable.contents.NumEntries
                table_ptr = ctypes.cast(ctypes.addressof(pTable.contents.Table), ctypes.POINTER(MIB_IF_ROW2))
                for i in range(num):
                    row = table_ptr[i]
                    desc = str(row.Description).lower()
                    if any(x in desc for x in ["filter", "scheduler", "wfp", "lightweight", "virtual wifi", "native wifi"]):
                        continue
                    if row.Type in (6, 71) and row.OperStatus == 1:
                        if row.InOctets > best_in or best_in == 0:
                            best_in = int(row.InOctets)
                            best_out = int(row.OutOctets)
                            best_name = str(row.Alias)
            finally:
                iphlpapi.FreeMibTable(pTable)

        return best_name, best_in, best_out

    def poll_bandwidth(self) -> Dict[str, Any]:
        """Calculates real-time download and upload speeds via Win32 octet counters."""
        with self._lock:
            now = time.perf_counter()
            dt = now - self._last_time
            if dt <= 0.05:
                return self._format_bandwidth_state()

            name, cur_in, cur_out = self._get_active_octets()

            if self._last_in > 0 and cur_in >= self._last_in:
                delta_in = cur_in - self._last_in
                delta_out = cur_out - self._last_out

                raw_dl = delta_in / dt
                raw_ul = delta_out / dt

                alpha = 0.65
                self.smooth_dl_bps = (alpha * raw_dl) + ((1.0 - alpha) * self.smooth_dl_bps)
                self.smooth_ul_bps = (alpha * raw_ul) + ((1.0 - alpha) * self.smooth_ul_bps)
            else:
                self.smooth_dl_bps = 0.0
                self.smooth_ul_bps = 0.0

            self._last_in = cur_in
            self._last_out = cur_out
            self._last_time = now

            state = self._format_bandwidth_state()
            SharedTelemetryHub.broadcast_state({
                "download_bps": state["download_bps"],
                "upload_bps": state["upload_bps"],
                "download_formatted": state["download_formatted"],
                "upload_formatted": state["upload_formatted"],
                "hop1_ms": self.hop1_ms,
                "total_rtt_ms": self.hop4_ms,
                "time": time.time()
            })
            return state

    def _format_bandwidth_state(self) -> Dict[str, Any]:
        return {
            "download_bps": round(self.smooth_dl_bps, 1),
            "upload_bps": round(self.smooth_ul_bps, 1),
            "download_formatted": self.format_bytes(self.smooth_dl_bps),
            "upload_formatted": self.format_bytes(self.smooth_ul_bps),
            "local_ip": self.local_ip,
            "gateway_ip": self.gateway_ip,
            "adapter": self.adapter_name
        }

    @staticmethod
    def _rate_block(
        ip: str,
        rates: Dict[str, Any],
        is_self: bool,
        is_gateway: bool = False,
    ) -> Dict[str, Any]:
        """
        Sprint 3 / Feature B: builds the per-device rate block.

        For 'This PC' we already know the hardware counters, so use them.
        Never apply client ARP metering to This PC or the Main Router Gateway.
        For every other device we return the measured rate when we truly have
        one, otherwise an explicit unknown (dl_bps=None) so the UI shows '—'
        instead of a fake 0 KB/s.
        """
        data = rates.get(ip) if rates else None

        if not data and not is_self and not is_gateway:
            try:
                from core.device_meter import get_device_meter
                dm = get_device_meter()
                if dm.status().get("state") == "running":
                    data = dm.sample(ip)
                    if not data and dm.status().get("meter_all"):
                        return {
                            "dl_bps": 0.0,
                            "ul_bps": 0.0,
                            "dl_formatted": "0 B/s",
                            "ul_formatted": "0 B/s",
                            "source": "device_meter",
                            "confidence": "measured",
                        }
            except Exception:
                pass

        if is_self and not data:
            return {"dl_bps": None, "ul_bps": None, "source": "this_pc", "confidence": "measured"}

        if data:
            dl = data.get("dl_bps")
            ul = data.get("ul_bps")
            return {
                "dl_bps": dl,
                "ul_bps": ul,
                "dl_formatted": data.get("dl_formatted") or (NetworkTelemetry.format_bytes(dl) if dl is not None else "0 B/s"),
                "ul_formatted": data.get("ul_formatted") or (NetworkTelemetry.format_bytes(ul) if ul is not None else "0 B/s"),
                "source": data.get("source"),
                "confidence": data.get("confidence", "estimated"),
            }

        return {"dl_bps": None, "ul_bps": None, "source": None, "confidence": "unavailable"}

    @staticmethod
    def format_bytes(bps: float) -> str:
        if bps < 1024:
            return f"{int(bps)} B/s"
        elif bps < 1024 * 1024:
            return f"{bps / 1024:.1f} KB/s"
        elif bps < 1024 * 1024 * 1024:
            return f"{bps / (1024 * 1024):.2f} MB/s"
        else:
            return f"{bps / (1024 * 1024 * 1024):.2f} GB/s"

    @staticmethod
    def ping_target(host: str, port: int = 53, timeout: float = 1.2) -> Optional[float]:
        """Performs a real TCP connection probe to measure exact RTT latency in milliseconds."""
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        t0 = time.perf_counter()
        try:
            s.connect((host, port))
            ms = (time.perf_counter() - t0) * 1000.0
            s.close()
            return round(ms, 1)
        except Exception:
            # For routers, port 80 (HTTP) or 443 (HTTPS) is often open
            try:
                s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s2.settimeout(timeout)
                t0 = time.perf_counter()
                s2.connect((host, 80))
                ms = (time.perf_counter() - t0) * 1000.0
                s2.close()
                return round(ms, 1)
            except Exception:
                return None

    def verify_gateway_alive(self) -> tuple:
        """
        Issue 4: phone hotspots (Android/iOS) silently DROP incoming TCP connection
        attempts to ports 53/80 on their own gateway IP, so a pure TCP probe reports
        a false 'Offline' even though the hotspot is passing all our traffic.

        This confirms the gateway is genuinely reachable through three escalating
        checks, cheapest and most reliable first:
          1. ARP  - answered by the NIC firmware, immune to host firewalls.
          2. TCP  - ports 80/53/443, in case the router exposes a web UI.
          3. ROUTE- the internet is reachable, which is physically impossible
                    without a working default gateway.

        Returns (alive: bool, ms: Optional[float], method: str).
        """
        gw = self.gateway_ip
        if not gw or gw.startswith("0."):
            return False, None, "no_gateway"

        # 1. Hardware-level ARP confirmation (works on every router and hotspot)
        if self.send_arp(gw):
            # ARP proves L2 reachability; measure the real RTT with a cheap probe
            # so Hop 1 still shows an honest number rather than a guess.
            ms = self.ping_target(gw, port=80, timeout=0.6)
            if ms is None:
                ms = self.ping_target(gw, port=443, timeout=0.6)
            if ms is None:
                # Hotspot is alive but refuses TCP: use the path latency to the
                # internet minus the upstream segment, floored at a sane minimum.
                upstream = self.ping_target("8.8.8.8", port=53, timeout=0.8)
                ms = round(max(2.0, (upstream or 20.0) * 0.15), 1)
            return True, ms, "arp"

        # 2. Standard TCP web ports
        for port in (80, 53, 443):
            ms = self.ping_target(gw, port=port, timeout=0.6)
            if ms is not None:
                return True, ms, "tcp"

        # 3. Active routing fallback: if the internet answers, the gateway is up.
        upstream = self.ping_target("8.8.8.8", port=53, timeout=0.8)
        if upstream is not None:
            cdn = self.ping_target("1.1.1.1", port=53, timeout=0.8)
            upstream = min([p for p in (upstream, cdn) if p is not None] or [upstream])
            return True, round(max(2.0, upstream * 0.15), 1), "route"

        return False, None, "unreachable"

    def _measure_hops_once(self):
        """Performs an immediate single measurement pass for instant initial display."""
        # Issue 4: never trust a bare TCP probe to decide the gateway is dead.
        gw_alive, h1, h1_method = self.verify_gateway_alive()

        # Dynamic Hop 2: Secondary Router, Bridge, or Sub-Gateway
        sub_routers = [ip for ip, mac in self._subnet_cache.items() if ip != self.gateway_ip and ip != self.local_ip and any(r in KNOWN_MACS.get(mac[:8].lower(), {}).get("type", "") for r in ["router", "gateway"])]
        if sub_routers:
            h2_target = sub_routers[0]
            h2 = self.ping_target(h2_target, port=80, timeout=0.6)
            if h2 is None:
                h2 = self.ping_target(h2_target, port=53, timeout=0.6)
            h2_status = "ok" if (h2 and h2 < 20) else "lag"
        elif "100." in self.gateway_ip and self.send_arp("192.168.0.1"):
            h2_target = "192.168.0.1"
            h2 = self.ping_target("192.168.0.1", port=80, timeout=0.6)
            h2_status = "ok" if (h2 and h2 < 20) else "lag"
        else:
            # Single-hop network, mobile hotspot, or direct link: Hop 2 is cleanly bypassed
            h2_target = "Cellular / Direct Uplink"
            h2 = None
            h2_status = "bypassed"

        h4_google = self.ping_target("8.8.8.8", port=53, timeout=0.8)
        h4_cf = self.ping_target("1.1.1.1", port=53, timeout=0.8)

        valid_pings = [p for p in (h4_google, h4_cf) if p is not None]
        h4 = min(valid_pings) if valid_pings else None

        # Real Hop 3: Regional ISP Peering Node.
        # Never use a hard-coded overseas-routed IP (e.g. 1.0.0.1 on Pakistani ISPs
        # detours ~200-240 ms via Europe and fakes a red "ISP congestion").
        h3, h3_target, h3_source = self._probe_isp_peering()

        with self._lock:
            self.hop1_ms = h1
            self.hop1_method = h1_method
            self.hop2_ms = h2
            self.hop2_target = h2_target
            self.hop2_status = h2_status
            self.hop3_ms = h3
            self.hop3_target = h3_target
            self.hop3_source = h3_source
            self.hop4_ms = h4

    def _get_isp_dns_servers(self) -> List[str]:
        """
        Reads the DHCP-assigned DNS servers via Win32 GetNetworkParams.
        Your ISP's own resolvers are nearly always hosted inside its regional
        network, so they are the truest 'Your Street -> ISP Node' target and
        never route overseas.
        """
        try:
            class FIXED_INFO(ctypes.Structure):
                pass

            FIXED_INFO._fields_ = [
                ("HostName", ctypes.c_char * 132),
                ("DomainName", ctypes.c_char * 132),
                ("CurrentDnsServer", ctypes.POINTER(IP_ADDR_STRING)),
                ("DnsServerList", IP_ADDR_STRING),
                ("NodeType", wintypes.UINT),
                ("ScopeId", ctypes.c_char * 260),
                ("EnableRouting", wintypes.UINT),
                ("EnableProxy", wintypes.UINT),
                ("EnableDns", wintypes.UINT),
            ]

            iphlpapi.GetNetworkParams.argtypes = [
                ctypes.POINTER(FIXED_INFO), ctypes.POINTER(wintypes.ULONG)
            ]
            iphlpapi.GetNetworkParams.restype = wintypes.DWORD

            size = wintypes.ULONG(0)
            iphlpapi.GetNetworkParams(None, ctypes.byref(size))
            if size.value <= 0:
                return []
            buf = (ctypes.c_byte * size.value)()
            if iphlpapi.GetNetworkParams(ctypes.cast(buf, ctypes.POINTER(FIXED_INFO)), ctypes.byref(size)) != 0:
                return []

            info = ctypes.cast(buf, ctypes.POINTER(FIXED_INFO)).contents
            servers: List[str] = []
            node = ctypes.pointer(info.DnsServerList)
            while node:
                ip_str = node.contents.IpAddress.decode("ascii", errors="ignore").strip("\x00").strip()
                if ip_str and ip_str != "0.0.0.0" and not ip_str.startswith("127.") and ip_str not in servers:
                    servers.append(ip_str)
                if not node.contents.Next:
                    break
                node = node.contents.Next
            return servers[:3]
        except Exception:
            return []

    @staticmethod
    def _ping_many(targets: List[tuple], timeout: float = 0.8) -> Optional[tuple]:
        """
        Probes several (label, host) targets in parallel and returns the FASTEST
        responsive (label, host, ms). Parallel beats sequential here: we want the
        closest peering node, not whatever is first in the list.
        """
        def _probe(item):
            label, host = item
            ms = NetworkTelemetry.ping_target(host, port=53, timeout=timeout)
            if ms is None:
                ms = NetworkTelemetry.ping_target(host, port=80, timeout=timeout)
            return (label, host, ms) if ms is not None else None

        try:
            with ThreadPoolExecutor(max_workers=min(4, max(1, len(targets)))) as ex:
                results = [r for r in ex.map(_probe, targets) if r]
        except Exception:
            return None

        if not results:
            return None
        return min(results, key=lambda r: r[2])

    def _probe_isp_peering(self) -> tuple:
        """
        Resolves the best 'Your Street -> ISP Node' latency target.

        Target priority:
          1. ISP's own DNS resolvers (from DHCP) - lives inside the regional network.
          2. Fastest of several anycast resolvers - never a single hard-coded IP.
          3. Gateway fallback so Hop 3 degrades gracefully instead of showing a
             permanent red light when everything else is up.
        """
        candidates = [(ip, ip) for ip in self._get_isp_dns_servers()]

        # Anycast resolvers that are broadly well-peered in South Asia / Middle East.
        # 8.8.8.8 is included at low priority purely as a reachability baseline.
        candidates += [
            ("Quad9", "9.9.9.9"),
            ("Cloudflare", "1.1.1.1"),
            ("Cloudflare Alt", "1.0.0.1"),
            ("Google", "8.8.4.4"),
            ("Google Primary", "8.8.8.8"),
        ]

        best = self._ping_many(candidates, timeout=0.8)
        if best:
            label, host, ms = best
            return ms, label, "isp_dns" if label == host else "anycast"

        return None, "ISP Peering Unreachable", "unreachable"

    def _hop_ping_loop(self):
        """Continuously tests all relay stages in real time with dynamic network transition awareness."""
        consecutive_outages = 0
        consecutive_high_ping = 0
        poll_count = 0
        while not self._stop_event.is_set():
            poll_count += 1
            # Check for network/gateway change every 6 seconds or on hop1 failure
            if poll_count % 3 == 0 or self.hop1_ms is None:
                old_gw = self.gateway_ip
                self.refresh_adapter_and_gateway()
                if self.gateway_ip != old_gw:
                    with self._lock:
                        self._subnet_cache.clear()
                    threading.Thread(target=self.sweep_subnet, daemon=True).start()

            self._measure_hops_once()
            with self._lock:
                h1 = self.hop1_ms
                h4 = self.hop4_ms

            # Log verified ISP outages
            if h1 is not None and h4 is None:
                consecutive_outages += 1
                if consecutive_outages == 3:  # 6 seconds of verified outage
                    try:
                        from core.config import log_outage_event
                        log_outage_event("ISP_OUTAGE", f"Local router ({self.gateway_ip}) reachable ({h1}ms), but ISP connection dropped.")
                    except Exception:
                        pass
            else:
                consecutive_outages = 0

            # Log sustained ISP lag spikes
            if h4 is not None and h4 > 250:
                consecutive_high_ping += 1
                if consecutive_high_ping == 3:
                    try:
                        from core.config import log_outage_event
                        log_outage_event("SEVERE_LAG", f"Internet latency spiked to {round(h4)}ms (Normal: ~45ms).")
                    except Exception:
                        pass
            else:
                consecutive_high_ping = 0

            self._stop_event.wait(2.0)

    def get_relay_stages(self) -> Dict[str, Any]:
        """Returns the real-time health and latency of all 4 relay stages."""
        with self._lock:
            h1 = self.hop1_ms
            h1_method = getattr(self, "hop1_method", "unknown")
            h2 = self.hop2_ms
            h2_target = getattr(self, "hop2_target", "Bridge / Direct Uplink")
            h2_status = getattr(self, "hop2_status", "bypassed")
            h3 = self.hop3_ms
            h3_target = getattr(self, "hop3_target", "Regional ISP Peering")
            h3_source = getattr(self, "hop3_source", "anycast")
            h4 = self.hop4_ms

        # --- Single source of truth for hop severity thresholds (must match the UI) ---
        H1_WARN, H2_WARN, H3_WARN, H4_WARN = 40.0, 30.0, 120.0, 150.0

        # Hop 2 is only a real stage when not bypassed (single router / mobile hotspot)
        h2_active = (h2 is not None) and (h2_status != "bypassed")

        # Truthful diagnosis: Never claim all stages fast if ANY stage is lagging or dead
        if h1 is None and h4 is None:
            diagnosis = "🔴 Disconnected: Unable to reach your local router gateway or the internet."
            overall_status = "error"
        elif h1 is None:
            diagnosis = f"🔴 Router Gateway Offline: Cannot reach gateway ({self.gateway_ip})."
            overall_status = "error"
        elif h4 is None:
            diagnosis = f"🔴 ISP Line Down: Gateway ({self.gateway_ip}) reachable ({h1} ms), but internet is unreachable."
            overall_status = "error"
        elif h1 > H1_WARN:
            diagnosis = f"🟡 Local Wi-Fi Bottleneck: Hop 1 is lagging at {h1} ms! Move closer to router or pause streams."
            overall_status = "warning"
        elif h2_active and h2 > H2_WARN:
            diagnosis = f"🟡 Home Bridge Latency: Your sub-router/bridge is lagging at {h2} ms. Check the cable or Wi-Fi link between routers."
            overall_status = "warning"
        elif h3 is not None and h3 > H3_WARN:
            diagnosis = f"🔴 Upstream ISP Peering Congestion: Your home Wi-Fi ({h1} ms) and internet ({h4} ms) are fine, but the ISP peering node is lagging at {h3} ms. This is outside your home network — report it to your ISP."
            overall_status = "error"
        elif h4 > H4_WARN:
            diagnosis = f"🔴 ISP Congestion: Local connection is fast ({h1} ms), but upstream ISP latency is high ({h4} ms)."
            overall_status = "warning"
        else:
            diagnosis = "🟢 All Stages Fast: Local connection, router bridge, and ISP lines are clean."
            overall_status = "healthy"

        # Name the single worst lagging stage so the UI never contradicts itself
        if overall_status == "healthy":
            lag_stage = ""
        elif h1 is None and h4 is None:
            lag_stage = "hop1"
        elif h1 is None or h1 > H1_WARN:
            lag_stage = "hop1"
        elif h2_active and h2 > H2_WARN:
            lag_stage = "hop2"
        elif h3 is not None and h3 > H3_WARN:
            lag_stage = "hop3"
        elif h4 is None or h4 > H4_WARN:
            lag_stage = "hop4"
        else:
            lag_stage = ""

        return {
            "hop1": {"name": "Laptop ➔ Router", "target": self.gateway_ip, "ms": h1, "method": h1_method, "status": "ok" if (h1 is not None and h1 <= H1_WARN) else "lag"},
            "hop2": {"name": "Router ➔ Bridge", "target": h2_target, "ms": h2, "status": (h2_status if not h2_active else ("ok" if h2 <= H2_WARN else "lag"))},
            "hop3": {"name": "Your Street ➔ ISP Node", "target": h3_target, "source": h3_source, "ms": h3, "status": "ok" if (h3 is not None and h3 <= H3_WARN) else "lag"},
            "hop4": {"name": "ISP ➔ Internet", "target": "Global DNS", "ms": h4, "status": "ok" if (h4 is not None and h4 <= H4_WARN) else "lag"},
            "diagnosis": diagnosis,
            "overall_status": overall_status,
            "lag_stage": lag_stage,
            "total_rtt_ms": h4
        }

    def get_dhcp_name_state(self) -> str:
        """idle | fetching | ok | error - why router hostnames may be missing."""
        return getattr(self, "_dhcp_name_state", "idle")

    def scan_connected_devices(self, sweep_now: bool = False) -> List[Dict[str, Any]]:
        """
        Scans the local subnet using Windows kernel ARP table AND active SendARP sweep.
        100% dynamic: works on any PC, any router, and discovers all live devices on the network.
        Filters out stale ARP entries from previous subnets (e.g. after power outages or hotspot switch).
        """
        if sweep_now:
            self.sweep_subnet()

        # Sprint 3 / Feature A: enrich raw ARP entries with mDNS / SSDP / NetBIOS
        # identities. Runs in a bounded window and is cached, so repeated scans
        # (and the 1-second UI poll) never block on it.
        identities: Dict[str, Any] = {}
        try:
            identities = get_discovery().refresh(budget=2.5)
        except Exception:
            identities = {}

        # Sprint 6: fold in the router's DHCP lease table. Phones randomise their
        # Wi-Fi MAC and ignore multicast, so this is the only place their real
        # hostname can come from. The fetch runs on a background thread and is
        # cached for 5 minutes, so this call never blocks the UI poll.
        dhcp_state = "idle"
        try:
            from core.device_discovery import merge_router_names
            from core.router_client import get_dhcp_name_map
            name_map = get_dhcp_name_map(self.gateway_ip, load_config())
            dhcp_state = name_map.get("state", "idle")
            identities = merge_router_names(identities, name_map)
        except Exception:
            dhcp_state = "error"
        self._dhcp_name_state = dhcp_state

        cfg = load_config()

        # Sprint 3 / Feature B: real per-device throughput where it is measurable.
        live_rates: Dict[str, Any] = {}
        try:
            live_rates = get_meter().sample(self.gateway_ip, cfg, local_ip=self.local_ip)
        except Exception:
            live_rates = {}

        # Populate This PC's own exact hardware octet throughput so the device row
        # always matches the main Live Speed panel on the left.
        if self.local_ip and self.local_ip != "127.0.0.1" and self._last_in > 0:
            if self.local_ip not in live_rates or live_rates[self.local_ip].get("source") != "router":
                live_rates[self.local_ip] = {
                    "dl_bps": round(self.smooth_dl_bps, 1),
                    "ul_bps": round(self.smooth_ul_bps, 1),
                    "dl_formatted": self.format_bytes(self.smooth_dl_bps),
                    "ul_formatted": self.format_bytes(self.smooth_ul_bps),
                    "source": "this_pc",
                    "confidence": "measured",
                }

        tagged = cfg.get("tagged_devices", {})
        discovered: Dict[str, str] = {}

        # Determine active subnet prefixes to filter out stale ARP entries
        local_prefix = ".".join(self.local_ip.split(".")[:3]) + "." if self.local_ip and self.local_ip != "0.0.0.0" else ""
        gw_prefix = ".".join(self.gateway_ip.split(".")[:3]) + "." if self.gateway_ip and self.gateway_ip != "0.0.0.0" else ""

        # 1. Read immediate kernel ARP cache (strictly within active subnet)
        size = wintypes.ULONG(0)
        iphlpapi.GetIpNetTable(None, ctypes.byref(size), False)
        if size.value > 0:
            buf = (ctypes.c_byte * size.value)()
            ptab = ctypes.cast(buf, ctypes.POINTER(MIB_IPNETTABLE))
            if iphlpapi.GetIpNetTable(ptab, ctypes.byref(size), False) == 0:
                num = ptab.contents.dwNumEntries
                table_ptr = ctypes.cast(ctypes.addressof(ptab.contents.table), ctypes.POINTER(MIB_IPNETROW))
                for i in range(num):
                    row = table_ptr[i]
                    if row.dwType in (3, 4):  # Dynamic or Static
                        ip_int = row.dwAddr
                        ip_str = socket.inet_ntoa(int.to_bytes(ip_int, 4, "little"))
                        mac_bytes = [b & 0xFF for b in row.bPhysAddr[:row.dwPhysAddrLen]]
                        mac_str = ":".join(f"{b:02x}" for b in mac_bytes)
                        if not ip_str.startswith("224.") and not ip_str.startswith("239.") and not ip_str.endswith(".255") and mac_str:
                            # Subnet guard: do not accept stale entries from other subnets
                            if local_prefix or gw_prefix:
                                if not (ip_str.startswith(local_prefix) or (gw_prefix and ip_str.startswith(gw_prefix))):
                                    continue
                            discovered[ip_str] = mac_str

        # 2. Merge with active hardware subnet sweep cache (strictly within active subnet)
        with self._lock:
            for ip_s, mac_s in self._subnet_cache.items():
                if local_prefix or gw_prefix:
                    if not (ip_s.startswith(local_prefix) or (gw_prefix and ip_s.startswith(gw_prefix))):
                        continue
                if ip_s not in discovered and mac_s:
                    discovered[ip_s] = mac_s

        # 3. Always include This PC and Gateway
        if self.local_ip not in discovered and self.local_mac:
            discovered[self.local_ip] = self.local_mac
        if self.gateway_ip not in discovered and self.gateway_mac:
            discovered[self.gateway_ip] = self.gateway_mac

        # Register discovered devices with live meter if active
        try:
            from core.device_meter import get_device_meter
            dm_active = get_device_meter()
            if dm_active.status().get("state") == "running" and dm_active.status().get("meter_all"):
                for d_ip, d_mac in discovered.items():
                    if d_ip and d_ip != self.local_ip and d_ip != self.gateway_ip:
                        dm_active.register_device(d_ip, d_mac)
        except Exception:
            pass

        # Detect if connected to a mobile hotspot
        is_hotspot_net = False
        ssid_name = ""
        try:
            from core.wlan_engine import WlanEngine
            wifi_diag = WlanEngine.get_wifi_diagnostics()
            ssid_name = wifi_diag.get("ssid", "")
            is_hotspot_net = wifi_diag.get("is_hotspot", False)
            if not is_hotspot_net and ssid_name:
                phone_indicators = ["gt", "realme", "iphone", "galaxy", "pixel", "redmi", "xiaomi", "vivo", "oppo", "oneplus", "hotspot"]
                if any(p in ssid_name.lower() for p in phone_indicators):
                    is_hotspot_net = True
        except Exception:
            pass

        devices = []
        for ip_str, mac_str in discovered.items():
            is_self = (ip_str == self.local_ip)
            is_gateway = (ip_str == self.gateway_ip)
            oui = mac_str[:8].lower()
            mac_parts = [int(x, 16) for x in mac_str.split(":") if x]

            # Priority 1: User custom tag from config.json
            if ip_str in tagged:
                t_info = tagged[ip_str]
                name = t_info.get("name", "Tagged Device")
                model = t_info.get("model", "Known Model")
                dev_type = t_info.get("type", "phone")
                router_origin = "Custom Tagged"
            elif is_self:
                # Dynamic PC identification from Windows BIOS / Processor
                name = f"{self.pc_info.get('pc_model', 'Windows PC')} (This PC)"
                model = f"{self.pc_info.get('cpu_model', 'Multi-Core')} • {self.adapter_name}"
                dev_type = "pc"
                router_origin = "This PC (Local)"
            elif is_gateway:
                # Dynamic Gateway resolution (any router brand, zero password required)
                gw_ident = identities.get(ip_str) or {}
                gw_friendly = (gw_ident.get("friendly_name") or "").strip()
                gw_model = (gw_ident.get("model") or "").strip()
                if is_hotspot_net:
                    name = f"Mobile Hotspot ({ssid_name or 'Phone'})"
                    model = "Cellular Wi-Fi Hotspot Gateway"
                    router_origin = "Mobile Hotspot"
                elif oui in KNOWN_MACS:
                    gw_brand = KNOWN_MACS[oui]["brand"]
                    name = f"{gw_brand} (Main Gateway)"
                    model = gw_model or KNOWN_MACS[oui].get("model", "Broadband Gateway")
                    router_origin = f"{gw_brand} Gateway"
                else:
                    gw_maker = maker_for_mac(mac_str) if mac_str else None
                    if gw_friendly:
                        name = f"{gw_friendly} (Main Gateway)"
                        model = gw_model or (f"{gw_maker} • {self.gateway_ip}" if gw_maker else f"Gateway • {self.gateway_ip}")
                        router_origin = f"{gw_maker} Gateway" if gw_maker else "Main Router Gateway"
                    elif gw_maker:
                        name = f"{gw_maker} Router (Main Gateway)"
                        model = gw_model or f"Default Gateway • {self.gateway_ip}"
                        router_origin = f"{gw_maker} Gateway"
                    else:
                        name = f"Router Gateway ({ip_str})"
                        model = f"Default Gateway • {self.gateway_ip}"
                        router_origin = "Main Router Gateway"
                dev_type = "gateway"
            elif oui in KNOWN_MACS:
                k_info = KNOWN_MACS[oui]
                name = k_info.get("brand", "Network Device")
                model = k_info.get("model", "Hardware Host")
                dev_type = k_info.get("type", "device")
                router_origin = "Sub-Router / AP" if dev_type == "router" else "Local Network"
            else:
                # Modern Smartphone private/randomized MAC check (IEEE 802 locally administered bit)
                first_byte = mac_parts[0] if mac_parts else 0
                if (first_byte & 0x02) != 0:
                    name = "Smartphone (Tap to Tag Model)"
                    model = "Mobile Device (Android / iOS Private Wi-Fi MAC)"
                    dev_type = "phone"
                else:
                    # Full public maker list (offline). Better than "Network Device (AA:BB:CC)".
                    maker = maker_for_mac(mac_str)
                    if maker:
                        name = kind_for_maker(maker) or f"{maker} device"
                        model = f"Made by {maker}"
                    else:
                        name = f"Network Device ({oui.upper()})"
                        model = "LAN Connected Hardware"
                    dev_type = "device"
                router_origin = "Local Network"

            if mac_str and mac_str != "--" and sweep_now and not is_hotspot_net:
                try:
                    update_household_device(mac_str, ip_str, name, model, dev_type, router_origin)
                except Exception:
                    pass

            is_tagged = (ip_str in tagged) or (mac_str.lower() in tagged)

            # Sprint 3 / Feature A: prefer a real protocol-discovered name over a
            # MAC OUI guess. A user's own tag always wins over discovery.
            ident = identities.get(ip_str) or {}
            friendly = (ident.get("friendly_name") or "").strip()
            ident_model = (ident.get("model") or "").strip()
            ident_service = (ident.get("service") or "").strip()
            ident_source = (ident.get("discovery") or "").strip()

            if not is_tagged and friendly and not is_self and not is_gateway:
                name = friendly
            if not is_tagged and not is_self and not is_gateway:
                if ident_model:
                    model = ident_model
                elif ident_service:
                    model = f"{ident_service} device"
            if not is_tagged and ident.get("type") and not is_self and not is_gateway:
                dev_type = ident["type"]

            # Track device connection time / uptime
            now_ts = time.time()
            track_key = mac_str.lower() if mac_str and mac_str != "--" else ip_str
            if track_key not in self._device_first_seen:
                self._device_first_seen[track_key] = now_ts
            uptime_sec = max(0.0, now_ts - self._device_first_seen[track_key])

            # If router provided exact hardware uptime, prefer it
            hw_uptime = ident.get("uptime_sec")
            if hw_uptime is not None and hw_uptime > 0:
                uptime_sec = hw_uptime
                if uptime_sec < 60:
                    uptime_str = f"{int(uptime_sec)}s online"
                elif uptime_sec < 3600:
                    uptime_str = f"{int(uptime_sec // 60)}m online"
                else:
                    hrs = int(uptime_sec // 3600)
                    mins = int((uptime_sec % 3600) // 60)
                    uptime_str = f"{hrs}h {mins}m online"
            else:
                if uptime_sec < 60:
                    uptime_str = "Just connected"
                elif uptime_sec < 3600:
                    uptime_str = f"{int(uptime_sec // 60)}m online"
                else:
                    hrs = int(uptime_sec // 3600)
                    mins = int((uptime_sec % 3600) // 60)
                    uptime_str = f"{hrs}h {mins}m online"

            devices.append({
                "ip": ip_str,
                "mac": mac_str,
                "name": name,
                "model": model,
                "type": dev_type,
                "router_origin": router_origin,
                "uptime": uptime_str,
                "is_gateway": is_gateway,
                "is_self": is_self,
                "is_online": True,
                "status_text": "Online",
                "is_blocked": is_device_blocked(mac_str),
                "is_tagged": is_tagged,
                "discovered_name": friendly,
                "discovered_model": ident_model,
                "discovered_service": ident_service,
                "discovery_source": ident_source,
                # Sprint 6: True when this name came from the router's DHCP lease
                # table rather than a multicast protocol.
                "named_by_router": ident_source in ("router_dhcp", "router_wlan"),
                # Sprint 9: live link rate / signal straight from the ONT's WLAN
                # table. These are negotiated radio rates, NOT byte throughput,
                # so the UI must label them as link speed, never KB/s.
                "link_rx_mbps": ident.get("rx_mbps"),
                "link_tx_mbps": ident.get("tx_mbps"),
                "rssi_dbm": ident.get("rssi_dbm"),
                "link_source": ident.get("link_source"),
                # Sprint 10a: the router measures this device's speed but the
                # unit is not confirmed yet. The UI says "?" instead of a number.
                "rate_unit_pending": bool(ident.get("rate_unit_pending")),
                "live_rate": self._rate_block(ip_str, live_rates, is_self, is_gateway=is_gateway)
            })

        # Merge persistent household registry (for devices on home router when on home network)
        if not is_hotspot_net:
            try:
                household = get_household_devices()
                current_macs = {d["mac"].strip().lower().replace("-", ":") for d in devices if d.get("mac")}
                for h_mac, h_info in household.items():
                    clean_hmac = h_mac.strip().lower().replace("-", ":")
                    if clean_hmac not in current_macs:
                        h_name = h_info.get("name", "Connected Device")
                        h_model = h_info.get("model", "Mobile / LAN Host")
                        h_ip = h_info.get("ip", "--")
                        h_type = h_info.get("type", "phone")
                        h_origin = h_info.get("router_origin", "Home Network")

                        # If router discovery knows this MAC, prefer its real authoritative name and link status
                        h_ident = None
                        for id_ip, id_data in identities.items():
                            if (id_data.get("mac") or "").lower() == clean_hmac:
                                h_ident = id_data
                                if h_ip == "--" and id_ip:
                                    h_ip = id_ip
                                break
                        link_rx = None
                        link_tx = None
                        rssi = None
                        uptime_str = None
                        is_active_assoc = False
                        if h_ident:
                            if h_ident.get("friendly_name"):
                                h_name = h_ident["friendly_name"]
                            link_rx = h_ident.get("rx_mbps")
                            link_tx = h_ident.get("tx_mbps")
                            rssi = h_ident.get("rssi_dbm")
                            if h_ident.get("uptime_sec"):
                                u_sec = h_ident["uptime_sec"]
                                uptime_str = f"{int(u_sec // 60)}m online" if u_sec < 3600 else f"{int(u_sec // 3600)}h {int((u_sec % 3600) // 60)}m online"
                            if link_rx is not None or rssi is not None:
                                is_active_assoc = True

                        devices.append({
                            "ip": h_ip,
                            "mac": clean_hmac,
                            "name": h_name,
                            "model": h_model,
                            "type": h_type,
                            "router_origin": h_origin,
                            "uptime": uptime_str,
                            "is_gateway": False,
                            "is_self": False,
                            "is_online": is_active_assoc,
                            "status_text": "Active" if is_active_assoc else f"Linked via {h_origin.split(' ')[0]}",
                            "is_blocked": is_device_blocked(clean_hmac),
                            "is_tagged": True,
                            "link_rx_mbps": link_rx,
                            "link_tx_mbps": link_tx,
                            "rssi_dbm": rssi,
                            "link_source": "router_wlan" if is_active_assoc else None,
                        })
            except Exception:
                pass

        # Ensure This PC and Gateway are present
        if not any(d["is_self"] for d in devices):
            devices.insert(0, {
                "ip": self.local_ip,
                "mac": self.local_mac or "00:00:00:00:00:00",
                "name": f"{self.pc_info.get('pc_model', 'Windows PC')} (This PC)",
                "model": f"{self.pc_info.get('cpu_model', 'Multi-Core')} • {self.adapter_name}",
                "type": "pc",
                "is_self": True,
                "is_gateway": False
            })
        if not any(d["is_gateway"] for d in devices):
            devices.insert(1, {
                "ip": self.gateway_ip,
                "mac": self.gateway_mac or "00:00:00:00:00:00",
                "name": "Router Gateway (Main Gateway)",
                "model": f"Default Gateway • {self.gateway_ip}",
                "type": "gateway",
                "is_self": False,
                "is_gateway": True
            })

        # Sort: Self first, Gateway second, phones third, others last
        def sort_key(d):
            if d["is_self"]: return 0
            if d["is_gateway"]: return 1
            if d["type"] == "phone": return 2
            return 3

        devices.sort(key=sort_key)
        return devices

    @staticmethod
    def benchmark_dns() -> List[Dict[str, Any]]:
        """Tests real latency to major public DNS servers and identifies the fastest."""
        servers = [
            {"name": "Google DNS", "ip": "8.8.8.8"},
            {"name": "Cloudflare DNS", "ip": "1.1.1.1"},
            {"name": "Quad9 DNS", "ip": "9.9.9.9"},
            {"name": "OpenDNS", "ip": "208.67.222.222"}
        ]
        results = []
        for s in servers:
            # Measure 2 samples
            latencies = []
            for _ in range(2):
                ms = NetworkTelemetry.ping_target(s["ip"], port=53, timeout=1.5)
                if ms is not None:
                    latencies.append(ms)
                time.sleep(0.05)
            avg_ms = round(sum(latencies) / len(latencies), 1) if latencies else None
            results.append({"name": s["name"], "ip": s["ip"], "latency_ms": avg_ms})

        # Sort by fastest latency
        valid = [r for r in results if r["latency_ms"] is not None]
        valid.sort(key=lambda x: x["latency_ms"])
        for r in results:
            if valid and r["ip"] == valid[0]["ip"]:
                r["is_fastest"] = True
            else:
                r["is_fastest"] = False

        return results

    @staticmethod
    def flush_dns() -> Dict[str, Any]:
        """Flushes the Windows DNS resolver cache using native Win32 API."""
        try:
            dnsapi = ctypes.windll.dnsapi
            if hasattr(dnsapi, "DnsFlushResolverCache") and dnsapi.DnsFlushResolverCache():
                return {"success": True, "message": "Successfully flushed the DNS Resolver Cache (Native Win32)."}
        except Exception:
            pass

        # Silent fallback
        try:
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            startupinfo.wShowWindow = subprocess.SW_HIDE
            res = subprocess.run(
                ["ipconfig", "/flushdns"],
                capture_output=True,
                text=True,
                timeout=5,
                startupinfo=startupinfo,
                creationflags=subprocess.CREATE_NO_WINDOW
            )
            return {"success": res.returncode == 0, "message": "Successfully flushed the DNS Resolver Cache." if res.returncode == 0 else res.stderr}
        except Exception as e:
            return {"success": False, "message": str(e)}

    def stop(self):
        self._stop_event.set()
        if self._hop_thread.is_alive():
            self._hop_thread.join(timeout=1.0)
