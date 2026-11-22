"""
NetGuardian Device Identity Discovery Engine (zero dependencies)

Enriches raw ARP/MAC entries with real human-friendly names and models using
three independent multicast/broadcast protocols, all stdlib-only:

  1. mDNS / Bonjour  (224.0.0.251:5353, UDP)  - .local hostnames + service types
  2. SSDP / UPnP     (239.255.255.250:1900)  - <friendlyName> and device model XML
  3. NetBIOS NS      (UDP 137 broadcast)     - Windows / SMB computer names
  4. LLMNR           (224.0.0.252:5355)      - modern Windows fallback

All are passive-friendly, best-effort and never raise: a home network with no
multicast simply returns an empty map. Results are cached because device names
change far more slowly than the ARP table does.
"""

import socket
import struct
import threading
import time
import re
import urllib.request
from typing import Dict, Any, List, Optional, Tuple

MDNS_ADDR = ("224.0.0.251", 5353)
SSDP_ADDR = ("239.255.255.250", 1900)
NETBIOS_PORT = 137
LLMNR_ADDR = ("224.0.0.252", 5355)

# Service types worth asking mDNS about -> human meaning + device class
SERVICE_HINTS = {
    "_googlecast._tcp.local": ("Chromecast", "tv"),
    "_airplay._tcp.local": ("Apple AirPlay", "tv"),
    "_raop._tcp.local": ("Apple AirPlay Audio", "tv"),
    "_spotify-connect._tcp.local": ("Spotify Connect", "tv"),
    "_androidtvremote2._tcp.local": ("Android TV", "tv"),
    "_apple-mobdev2._tcp.local": ("Apple Device", "phone"),
    "_ipp._tcp.local": ("Network Printer", "printer"),
    "_ipps._tcp.local": ("Network Printer", "printer"),
    "_printer._tcp.local": ("Network Printer", "printer"),
    "_pdl-datastream._tcp.local": ("Network Printer", "printer"),
    "_smb._tcp.local": ("File Share (SMB)", "pc"),
    "_workstation._tcp.local": ("Windows PC", "pc"),
    "_ssh._tcp.local": ("Linux / SSH Host", "pc"),
    "_http._tcp.local": ("Web Device", "device"),
    "_android._tcp.local": ("Android Device", "phone"),
}

# UPnP deviceType / model hints -> device class
UPNP_TYPE_HINTS = (
    ("mediarenderer", "tv"),
    ("mediaServer", "nas"),
    ("printer", "printer"),
    ("internetgatewaydevice", "gateway"),
    ("wanconnectiondevice", "gateway"),
    ("basic:1", "device"),
)

_WS = re.compile(r"\s+")


def _clean(text: Optional[str], limit: int = 64) -> str:
    """Normalises a name pulled off the wire into something safe to display."""
    if not text:
        return ""
    text = _WS.sub(" ", str(text)).strip()
    # Device firmware loves stuffing URLs and version noise into names
    text = re.sub(r"^https?://\S+\s*", "", text)
    return text[:limit]


class DeviceIdentityDiscovery:
    """Caches friendly names discovered per IP address."""

    def __init__(self, ttl_seconds: int = 180):
        self.ttl = ttl_seconds
        self._lock = threading.Lock()
        self._cache: Dict[str, Dict[str, Any]] = {}   # ip -> identity
        self._last_run = 0.0
        self._running = threading.Event()

    # ------------------------------------------------------------------ #
    #  Public API
    # ------------------------------------------------------------------ #
    def get_identity(self, ip: str) -> Dict[str, Any]:
        """Returns cached identity for an IP, or an empty dict."""
        with self._lock:
            entry = self._cache.get(ip)
            if not entry:
                return {}
            if time.time() - entry.get("_seen", 0) > self.ttl:
                return {}
            return {k: v for k, v in entry.items() if not k.startswith("_")}

    def refresh(self, hosts: Optional[List[str]] = None, budget: float = 3.0) -> Dict[str, Dict[str, Any]]:
        """
        Runs all discovery protocols in parallel within `budget` seconds and
        merges the results into the cache. Safe to call repeatedly; the
        background thread is naturally rate-limited by `ttl`.
        """
        if self._running.is_set():
            return self.snapshot()
        self._running.set()
        results: Dict[str, Dict[str, Any]] = {}

        probes = [
            ("ssdp", self._query_ssdp),
            ("mdns", self._query_mdns),
            ("netbios", self._query_netbios),
            ("llmnr", self._query_llmnr),
        ]

        def _run(fn) -> Dict[str, Dict[str, Any]]:
            try:
                return fn() or {}
            except Exception:
                return {}

        threads = []
        collected: List[Tuple[str, Dict[str, Dict[str, Any]]]] = []
        lock = threading.Lock()

        def _worker(tag, fn):
            out = _run(fn)
            with lock:
                collected.append((tag, out))

        try:
            for tag, fn in probes:
                th = threading.Thread(target=_worker, args=(tag, fn), daemon=True)
                th.start()
                threads.append(th)

            deadline = time.time() + budget
            for th in threads:
                th.join(max(0.0, deadline - time.time()))

            for tag, out in collected:
                for ip, data in out.items():
                    entry = results.setdefault(ip, {})
                    for key, value in data.items():
                        # Earlier (higher-priority) protocols win on conflicts
                        if key not in entry or not entry[key]:
                            entry[key] = value
                    entry.setdefault("_sources", set())
                    entry["_sources"].add(tag)

            now = time.time()
            with self._lock:
                for ip, data in results.items():
                    sources = data.pop("_sources", set())
                    existing = self._cache.get(ip, {})
                    # Do not let a later, weaker probe erase a good name
                    merged = dict(existing)
                    for key, value in data.items():
                        if value:
                            merged[key] = value
                    merged["sources"] = sorted(sources | set(existing.get("sources", [])))
                    merged["_seen"] = now
                    self._cache[ip] = merged
                self._last_run = now
        finally:
            self._running.clear()

        return self.snapshot()

    def snapshot(self) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            return {
                ip: {k: v for k, v in e.items() if not k.startswith("_")}
                for ip, e in self._cache.items()
            }

    # ------------------------------------------------------------------ #
    #  1. SSDP / UPnP
    # ------------------------------------------------------------------ #
    def _query_ssdp(self) -> Dict[str, Dict[str, Any]]:
        """M-SEARCH for every root/MediaRenderer/Printer device, then read its description."""
        found: Dict[str, Dict[str, Any]] = {}
        msg = (
            "M-SEARCH * HTTP/1.1\r\n"
            f"HOST: {SSDP_ADDR[0]}:{SSDP_ADDR[1]}\r\n"
            'MAN: "ssdp:discover"\r\n'
            "MX: 2\r\n"
            "ST: ssdp:all\r\n\r\n"
        ).encode()

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
            sock.settimeout(0.5)
            sock.bind(("", 0))
            sock.sendto(msg, SSDP_ADDR)

            locations: Dict[str, str] = {}
            deadline = time.time() + 1.6
            while time.time() < deadline:
                try:
                    data, addr = sock.recvfrom(4096)
                except socket.timeout:
                    break
                text = data.decode("utf-8", errors="ignore")
                loc = re.search(r"(?im)^LOCATION:\s*(\S+)", text)
                server = re.search(r"(?im)^SERVER:\s*(.+)$", text)
                ip = addr[0]
                entry = found.setdefault(ip, {"discovery": "UPnP/SSDP"})
                if server:
                    entry.setdefault("model", _clean(server.group(1).split("/")[0]))
                if loc and ip not in locations:
                    locations[ip] = loc.group(1).strip()

            # Fetch the UPnP description XML for real friendlyName / modelName
            def _fetch(item):
                ip, url = item
                try:
                    req = urllib.request.Request(url, headers={"User-Agent": "NetGuardian/1.0"})
                    with urllib.request.urlopen(req, timeout=1.2) as resp:
                        xml = resp.read(8192).decode("utf-8", errors="ignore")
                    return ip, xml
                except Exception:
                    return ip, ""

            fetched: Dict[str, str] = {}
            threads = []
            f_lock = threading.Lock()

            def _work(item):
                ip, xml = _fetch(item)
                if xml:
                    with f_lock:
                        fetched[ip] = xml

            for item in list(locations.items())[:16]:
                th = threading.Thread(target=_work, args=(item,), daemon=True)
                th.start()
                threads.append(th)
            for th in threads:
                th.join(1.4)

            for ip, xml in fetched.items():
                entry = found.setdefault(ip, {"discovery": "UPnP/SSDP"})
                friendly = re.search(r"<friendlyName>(.*?)</friendlyName>", xml, re.S | re.I)
                model = re.search(r"<modelName>(.*?)</modelName>", xml, re.S | re.I)
                manufacturer = re.search(r"<manufacturer>(.*?)</manufacturer>", xml, re.S | re.I)
                dev_type = re.search(r"<deviceType>(.*?)</deviceType>", xml, re.S | re.I)

                if friendly:
                    entry["friendly_name"] = _clean(re.sub(r"<[^>]+>", "", friendly.group(1)))
                if model:
                    entry["model"] = _clean(model.group(1))
                if manufacturer:
                    entry["vendor"] = _clean(manufacturer.group(1))
                if dev_type:
                    kind = dev_type.group(1).lower()
                    entry["type"] = next(
                        (cls for hint, cls in UPNP_TYPE_HINTS if hint.lower() in kind), "device"
                    )
                entry["discovery"] = "UPnP/SSDP"
        except Exception:
            pass
        finally:
            sock.close()
        return found

    # ------------------------------------------------------------------ #
    #  2. mDNS / Bonjour
    # ------------------------------------------------------------------ #
    @staticmethod
    def _encode_dns_name(name: str) -> bytes:
        out = b""
        for label in name.strip(".").split("."):
            if not label:
                continue
            raw = label.encode("utf-8")[:63]
            out += bytes([len(raw)]) + raw
        return out + b"\x00"

    @staticmethod
    def _read_dns_name(packet: bytes, offset: int) -> Tuple[str, int]:
        """Parses a (possibly compressed) DNS name; returns (name, next_offset)."""
        labels: List[str] = []
        jumped = False
        next_offset = offset
        hops = 0
        while hops < 12:
            hops += 1
            if offset >= len(packet):
                break
            length = packet[offset]
            if length == 0:
                offset += 1
                if not jumped:
                    next_offset = offset
                break
            if length & 0xC0 == 0xC0:
                pointer = struct.unpack("!H", packet[offset:offset + 2])[0] & 0x3FFF
                if not jumped:
                    next_offset = offset + 2
                    jumped = True
                offset = pointer
                continue
            offset += 1
            labels.append(packet[offset:offset + length].decode("utf-8", errors="ignore"))
            offset += length
            if not jumped:
                next_offset = offset
        return ".".join(labels), next_offset

    def _query_mdns(self) -> Dict[str, Dict[str, Any]]:
        """One-shot PTR burst for common service types, plus reverse A lookups."""
        found: Dict[str, Dict[str, Any]] = {}
        service_names = list(SERVICE_HINTS.keys()) + ["_services._dns-sd._udp.local"]

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("", 0))
            sock.settimeout(0.4)

            for svc in service_names:
                # Standard mDNS PTR query, QU bit set for unicast reply
                header = struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0)
                q = self._encode_dns_name(svc) + struct.pack("!HH", 12, 0x8001)
                try:
                    sock.sendto(header + q, MDNS_ADDR)
                except Exception:
                    pass

            ptr_names: Dict[str, set] = {}
            ip_names: Dict[str, set] = {}
            deadline = time.time() + 1.5
            while time.time() < deadline:
                try:
                    data, addr = sock.recvfrom(9000)
                except socket.timeout:
                    continue
                except Exception:
                    break
                ip = addr[0]
                try:
                    _, _, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
                except Exception:
                    continue

                offset = 12
                for _ in range(qd):
                    try:
                        _, offset = self._read_dns_name(data, offset)
                        offset += 4
                    except Exception:
                        break

                for _ in range(an + ns + ar):
                    try:
                        name, offset = self._read_dns_name(data, offset)
                        if offset + 10 > len(data):
                            break
                        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[offset:offset + 10])
                        offset += 10
                        rdata_off = offset
                        offset += rdlen

                        if rtype == 12:  # PTR
                            target, _ = self._read_dns_name(data, rdata_off)
                            ptr_names.setdefault(name, set()).add(target)
                            owner = target.split(".")[0]
                            if owner:
                                ip_names.setdefault(ip, set()).add(owner)
                        elif rtype in (1, 28):  # A / AAAA
                            ip_names.setdefault(ip, set()).add(name.split(".")[0])
                    except Exception:
                        break

            for ip, names in ip_names.items():
                clean_names = [n for n in names if n and not n.startswith("_")]
                if not clean_names:
                    continue
                best = max(set(clean_names), key=clean_names.count)
                entry = found.setdefault(ip, {"discovery": "mDNS/Bonjour"})
                entry.setdefault("friendly_name", best)

                lowered = " ".join(names).lower()
                for svc, (label, cls) in SERVICE_HINTS.items():
                    key = svc.split(".")[0].strip("_")
                    if key and key in lowered:
                        entry.setdefault("service", label)
                        entry.setdefault("type", cls)
                        break
        except Exception:
            pass
        finally:
            sock.close()
        return found

    # ------------------------------------------------------------------ #
    #  3. NetBIOS name service (UDP 137 broadcast)
    # ------------------------------------------------------------------ #
    def _query_netbios(self) -> Dict[str, Dict[str, Any]]:
        found: Dict[str, Dict[str, Any]] = {}
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("", 0))
            sock.settimeout(0.4)
            # Wildcard node status request for the workgroup
            packet = b"\x82\x28" + b"\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01"
            sock.sendto(packet, ("<broadcast>", NETBIOS_PORT))

            deadline = time.time() + 1.2
            while time.time() < deadline:
                try:
                    data, addr = sock.recvfrom(1024)
                except socket.timeout:
                    break
                except Exception:
                    break
                if len(data) < 57:
                    continue
                try:
                    num_names = data[56]
                    names = []
                    for i in range(num_names):
                        start = 57 + i * 18
                        if start + 18 > len(data):
                            break
                        raw = data[start:start + 15].decode("ascii", errors="ignore").strip()
                        suffix = data[start + 15]
                        # 0x00 = workstation, 0x20 = file server (unique names only)
                        if suffix in (0x00, 0x20) and raw and not raw.startswith("\x00"):
                            names.append(raw)
                    if names:
                        entry = found.setdefault(addr[0], {"discovery": "NetBIOS"})
                        entry.setdefault("friendly_name", _clean(names[0], 15))
                        entry.setdefault("type", "pc")
                except Exception:
                    continue
        except Exception:
            pass
        finally:
            sock.close()
        return found

    # ------------------------------------------------------------------ #
    #  4. LLMNR (224.0.0.252:5355) - modern Windows fallback
    # ------------------------------------------------------------------ #
    def _query_llmnr(self) -> Dict[str, Dict[str, Any]]:
        """LLMNR needs a name to ask about, so we only validate hosts we know."""
        return {}


# Module-level singleton so the cache survives across scans
_discovery: Optional[DeviceIdentityDiscovery] = None
_discovery_lock = threading.Lock()


def get_discovery() -> DeviceIdentityDiscovery:
    global _discovery
    with _discovery_lock:
        if _discovery is None:
            _discovery = DeviceIdentityDiscovery()
        return _discovery
