"""
NetGuardian - honest one-click Optimize (and one-click Undo).

What it really does (nothing here can raise your plan's top speed):

1. Fastest DNS: times REAL lookups of popular sites against your current DNS
   and free public ones, and switches only if another one is clearly faster.
   Pages start loading sooner when name lookups are quicker.
2. Ad blocking (optional): uses a free ad-blocking DNS, so ad and tracker
   addresses never load.
3. Background apps go last: Windows' own documented policies limit Windows
   Update / Store background downloads (Delivery Optimization) and OneDrive
   uploads to a share of your speed, so calls, games and browsing come first.

Everything changed is recorded in config.json before it is changed, so Undo
puts back exactly what was there. Needs administrator rights.
"""

import json
import os
import random
import socket
import statistics
import struct
import subprocess
import time
from typing import Any, Dict, List, Optional, Tuple

# name, IPv4 pair, IPv6 pair, blocks_ads
PROVIDERS = [
    ("Cloudflare", ["1.1.1.1", "1.0.0.1"], ["2606:4700:4700::1111", "2606:4700:4700::1001"], False),
    ("Google", ["8.8.8.8", "8.8.4.4"], ["2001:4860:4860::8888", "2001:4860:4860::8844"], False),
    ("Quad9", ["9.9.9.9", "149.112.112.112"], ["2620:fe::fe", "2620:fe::9"], False),
    ("AdGuard (blocks ads)", ["94.140.14.14", "94.140.15.15"],
     ["2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"], True),
    ("Control D (blocks ads)", ["76.76.2.2", "76.76.10.2"], ["2606:1a40::2", "2606:1a40:1::2"], True),
]

TEST_DOMAINS = ["google.com", "youtube.com", "facebook.com", "wikipedia.org",
                "microsoft.com", "whatsapp.net", "amazon.com", "netflix.com"]

# Switch only when the new DNS is clearly better (avoid change for noise).
MIN_GAIN_MS = 5.0
MIN_GAIN_RATIO = 0.80
# Ad blocking may cost at most this much extra lookup time, or it is skipped.
ADS_MAX_EXTRA_MS = 40.0

# Background limits (Windows' documented policy values)
DO_KEY = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization"
OD_KEY = r"HKCU\SOFTWARE\Policies\Microsoft\OneDrive"
BACKGROUND_VALUES = [
    # (key, value name, data, plain-English effect)
    (DO_KEY, "DOPercentageMaxBackgroundBandwidth", 20,
     "Windows Update and Store background downloads use at most 20% of your speed"),
    (OD_KEY, "AutomaticUploadBandwidthPercentage", 25,
     "OneDrive uploads use at most 25% of your upload speed"),
]


# --------------------------------------------------------------------------- #
#  Real DNS lookup timing (stdlib only)
# --------------------------------------------------------------------------- #

def _dns_query_packet(domain: str) -> Tuple[int, bytes]:
    qid = random.randint(0, 0xFFFF)
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)   # recursion desired
    qname = b"".join(bytes([len(p)]) + p.encode() for p in domain.split(".")) + b"\x00"
    return qid, header + qname + struct.pack(">HH", 1, 1)       # A record, IN


def time_lookup(server: str, domain: str, timeout: float = 1.5) -> Optional[float]:
    """Milliseconds for one real DNS answer, or None if it failed."""
    fam = socket.AF_INET6 if ":" in server else socket.AF_INET
    qid, pkt = _dns_query_packet(domain)
    try:
        with socket.socket(fam, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            t0 = time.perf_counter()
            s.sendto(pkt, (server, 53))
            while True:
                data, _ = s.recvfrom(1500)
                if len(data) >= 12 and struct.unpack(">H", data[:2])[0] == qid:
                    rcode = data[3] & 0x0F
                    return (time.perf_counter() - t0) * 1000 if rcode in (0, 3) else None
    except OSError:
        return None


def score_server(server: str, rounds: int = 2) -> Optional[float]:
    """Median lookup time over popular sites. None if the server mostly fails."""
    times, fails = [], 0
    for _ in range(rounds):
        for d in TEST_DOMAINS:
            ms = time_lookup(server, d)
            if ms is None:
                fails += 1
            else:
                times.append(ms)
    if not times or fails > len(TEST_DOMAINS) * rounds // 3:
        return None
    return round(statistics.median(times), 1)


def choose_dns(current_ms: Optional[float], results: Dict[str, Optional[float]],
               want_ads_blocked: bool) -> Tuple[Optional[str], bool]:
    """
    Pure decision. Returns (provider to switch to or None to keep the current
    DNS, ads_skipped). Ad blocking is used only if the ad-blocking DNS is not
    much slower than a normal one - otherwise it would make pages slower, so it
    is skipped and the caller says why.
    """
    def best(blocks: bool) -> Optional[str]:
        pool = {n: ms for n, ms in results.items() if ms is not None and
                any(p[0] == n and p[3] == blocks for p in PROVIDERS)}
        return min(pool, key=pool.get) if pool else None

    normal, adblock = best(False), best(True)
    ref = min(x for x in (results.get(normal) if normal else None, current_ms) if x is not None)         if (normal or current_ms is not None) else None
    if want_ads_blocked and adblock:
        if ref is None or results[adblock] <= ref + ADS_MAX_EXTRA_MS:
            return adblock, False
    ads_skipped = bool(want_ads_blocked)
    if normal is None:
        return None, ads_skipped
    if current_ms is None:
        return normal, ads_skipped
    if results[normal] <= current_ms - MIN_GAIN_MS and results[normal] <= current_ms * MIN_GAIN_RATIO:
        return normal, ads_skipped
    return None, ads_skipped


# --------------------------------------------------------------------------- #
#  System changes (PowerShell / registry), all recorded for Undo
# --------------------------------------------------------------------------- #

def _ps(script: str, timeout: int = 40) -> subprocess.CompletedProcess:
    return subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                          capture_output=True, text=True, timeout=timeout,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


def _active_adapter() -> Optional[Dict[str, Any]]:
    """The adapter that carries the internet (lowest-metric default route)."""
    r = _ps(
        "$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | "
        "Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1; "
        "if ($r) { $i = $r.InterfaceIndex; "
        "$a = Get-NetAdapter -InterfaceIndex $i; "
        "$d = Get-DnsClientServerAddress -InterfaceIndex $i; "
        "$k = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\' + $a.InterfaceGuid; "
        "$k6 = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters\\Interfaces\\' + $a.InterfaceGuid; "
        "$s4 = (Get-ItemProperty $k -Name NameServer -ErrorAction SilentlyContinue).NameServer; "
        "$s6 = (Get-ItemProperty $k6 -Name NameServer -ErrorAction SilentlyContinue).NameServer; "
        "[pscustomobject]@{ index=$i; name=$a.Name; "
        "servers=@($d | ForEach-Object { $_.ServerAddresses }); "
        "static4=[string]$s4; static6=[string]$s6 } | ConvertTo-Json -Compress }")
    try:
        info = json.loads(r.stdout.strip())
        info["servers"] = [s for s in (info.get("servers") or []) if s]
        return info
    except Exception:
        return None


def _reg_read(key: str, name: str) -> Optional[int]:
    hive, sub = key.split("\\", 1)
    r = _ps(f"(Get-ItemProperty -Path '{hive}:\\{sub}' -Name '{name}' "
            f"-ErrorAction SilentlyContinue).'{name}'")
    out = r.stdout.strip()
    return int(out) if out.lstrip("-").isdigit() else None


def _reg_write(key: str, name: str, value: Optional[int]) -> bool:
    hive, sub = key.split("\\", 1)
    path = f"{hive}:\\{sub}"
    if value is None:
        script = f"Remove-ItemProperty -Path '{path}' -Name '{name}' -ErrorAction SilentlyContinue"
    else:
        script = (f"if (-not (Test-Path '{path}')) {{ New-Item -Path '{path}' -Force | Out-Null }}; "
                  f"New-ItemProperty -Path '{path}' -Name '{name}' -Value {int(value)} "
                  f"-PropertyType DWord -Force | Out-Null")
    return _ps(script).returncode == 0


def _flush_dns() -> None:
    _ps("Clear-DnsClientCache")


def _state() -> Dict[str, Any]:
    from core.config import load_config
    return load_config().get("optimizer") or {}


def _save_state(state: Dict[str, Any]) -> None:
    from core.config import load_config, save_config
    cfg = load_config()
    if state:
        cfg["optimizer"] = state
    else:
        cfg.pop("optimizer", None)
    save_config(cfg)


def status() -> Dict[str, Any]:
    st = _state()
    return {"active": bool(st), "applied_at": st.get("applied_at"),
            "summary": st.get("summary", [])}


def optimize(block_ads: bool = True, background_last: bool = True,
             fastest_dns: bool = True) -> Dict[str, Any]:
    """Applies the chosen optimizations. Returns plain-English results."""
    from core.app_traffic import is_admin
    if not is_admin():
        return {"ok": False, "message": "Optimize needs administrator permission. Reopen "
                                        "NetGuardian and click Yes when Windows asks."}
    if _state():
        return {"ok": False, "message": "Already optimized. Use Undo first to start fresh."}

    state: Dict[str, Any] = {"applied_at": time.strftime("%Y-%m-%d %H:%M"), "summary": []}
    lines: List[str] = []

    # ---- DNS ---------------------------------------------------------- #
    if fastest_dns or block_ads:
        adapter = _active_adapter()
        if not adapter:
            lines.append("DNS: could not find the network adapter in use, so DNS was not changed.")
        else:
            current = [s for s in adapter["servers"]]
            cur_v4 = [s for s in current if ":" not in s]
            current_ms = score_server(cur_v4[0]) if cur_v4 else None
            results = {p[0]: score_server(p[1][0]) for p in PROVIDERS}
            pick, ads_skipped = choose_dns(current_ms, results, want_ads_blocked=block_ads)
            if ads_skipped:
                ab = min((results[p[0]] for p in PROVIDERS if p[3] and results[p[0]]), default=None)
                lines.append(f"Ads: not blocked - the free ad-blocking DNS answers in about "
                             f"{ab} ms from your location, much slower than yours "
                             f"({current_ms} ms), so it would make pages slower.")
            if pick is None:
                lines.append(f"DNS: your current DNS is already about as fast "
                             f"({current_ms} ms) - left unchanged.")
            else:
                prov = next(p for p in PROVIDERS if p[0] == pick)
                addrs = prov[1] + prov[2]
                quoted = ",".join(f"'{a}'" for a in addrs)
                r = _ps(f"Set-DnsClientServerAddress -InterfaceIndex {int(adapter['index'])} "
                        f"-ServerAddresses @({quoted})")
                after = _active_adapter() or {}
                if r.returncode == 0 and prov[1][0] in (after.get("servers") or []):
                    _flush_dns()
                    state["dns"] = {"index": adapter["index"], "adapter": adapter["name"],
                                    "static4": adapter.get("static4", ""),
                                    "static6": adapter.get("static6", ""),
                                    "provider": pick}
                    gain = (f"lookups {current_ms} ms -> {results[pick]} ms"
                            if current_ms else f"lookups {results[pick]} ms")
                    lines.append(f"DNS: switched to {pick} ({gain}).")
                    if prov[3]:
                        lines.append("Ads: ad and tracker addresses are now blocked.")
                else:
                    lines.append("DNS: Windows did not accept the change, so nothing was changed.")

    # ---- Background apps go last ------------------------------------- #
    if background_last:
        changed = []
        for key, name, data, effect in BACKGROUND_VALUES:
            before = _reg_read(key, name)
            if _reg_write(key, name, data) and _reg_read(key, name) == data:
                changed.append({"key": key, "name": name, "before": before})
                lines.append(effect + ".")
        if changed:
            state["background"] = changed
        else:
            lines.append("Background limits: Windows did not accept them; nothing was changed.")

    if "dns" not in state and "background" not in state:
        return {"ok": True, "changed": False, "lines": lines,
                "message": " ".join(lines) or "Nothing needed changing."}
    state["summary"] = lines
    _save_state(state)
    return {"ok": True, "changed": True, "lines": lines, "message": " ".join(lines)}


def undo() -> Dict[str, Any]:
    """Puts back exactly what Optimize changed."""
    from core.app_traffic import is_admin
    st = _state()
    if not st:
        return {"ok": True, "message": "Nothing to undo."}
    if not is_admin():
        return {"ok": False, "message": "Undo needs administrator permission."}
    problems = []
    dns = st.get("dns")
    if dns:
        idx = int(dns["index"])
        old = [s for s in (dns.get("static4", "") + "," + dns.get("static6", "")).replace(" ", ",").split(",") if s]
        # Back to automatic (from the router) for IPv4 and IPv6 first, then
        # re-apply any servers the user had typed in by hand before.
        r = _ps(f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ResetServerAddresses")
        if r.returncode == 0 and old:
            quoted = ",".join(f"'{a}'" for a in old)
            r = _ps(f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ServerAddresses @({quoted})")
        if r.returncode != 0:
            problems.append("DNS could not be restored")
        _flush_dns()
    for item in st.get("background", []):
        if not _reg_write(item["key"], item["name"], item.get("before")):
            problems.append(f"{item['name']} could not be restored")
    if problems:
        return {"ok": False, "message": "Undo was partly done: " + "; ".join(problems) + "."}
    _save_state({})
    return {"ok": True, "message": "Undone. Your DNS and background settings are back to how they were."}
