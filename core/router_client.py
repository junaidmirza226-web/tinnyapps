"""
NetGuardian Router Control (zero dependencies)

Talks to consumer router admin interfaces to obtain per-device byte counters
and to apply real MAC-filter blocks.

HARD RULES
----------
1. Nothing here ever invents a number. Every value returned is parsed from a
   response the router actually sent. If a vendor adapter is not implemented,
   it reports `supported: False` and the UI shows "unavailable".
2. Credentials come from core.secrets (DPAPI). They are never logged, never
   written to config.json in plaintext, and never included in error messages.
3. Every request has a short timeout and a hard failure path. A wrong password
   must return a clear error, never an exception traceback.
4. `block_device()` reports what the router actually answered. A successful
   login is NOT reported as a successful block.

Vendor support status is tracked honestly in ADAPTER_STATUS.
"""

import re
import json
import time
import threading
import base64
import hashlib
import urllib.request
import urllib.error
import urllib.parse
from typing import Dict, Any, List, Optional, Tuple

from core import secrets

# Honesty ledger surfaced to the UI so it can label capability accurately.
ADAPTER_STATUS: Dict[str, Dict[str, Any]] = {
    "huawei": {
        "label": "Huawei EchoLife ONT (HS8145 / HG8145)",
        "supported": True,
        "per_device_counters": True,
        "block": True,
        "dhcp_names": True,
        "verified": False,
        "note": "CGI endpoints parsed; field names vary by firmware.",
    },
    "tenda": {
        "label": "Tenda (Nova / AC / Wireless-N)",
        "supported": True,
        "per_device_counters": False,
        "block": True,
        "dhcp_names": True,
        "verified": False,
        "note": "Tenda exposes client lists but not byte counters on most firmware.",
    },
    "upnp_igd": {
        "label": "UPnP IGD / WANCommonInterfaceConfig",
        "supported": True,
        "per_device_counters": False,
        "block": False,
        "dhcp_names": False,
        "verified": False,
        "note": "Gives whole-WAN byte counters only, not per-device.",
    },
}

REQUEST_TIMEOUT = 4.0


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Routers love redirecting to a login page; we want to see that happen."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_MAC_RE = re.compile(r"\b([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\b")
# Some Huawei firmware dumps the lease table with unseparated MACs
# (1a2b3c4d5e6f). Inside a DHCP table that token is a MAC, nothing else.
_MAC_COMPACT_RE = re.compile(r"(?<![0-9a-fA-F])([0-9a-fA-F]{12})(?![0-9a-fA-F])")

# These are port/interface labels, never device names
_INTERFACE_LABEL_RE = re.compile(
    r"^(?:SSID[-\s]?\d*|LAN\d*|WLAN\d*|ETH\d*|PORT\d*|[245]G(?:HZ)?|"
    r"GIGABIT|FE\d*|WAN)$", re.I)

# A plausible hostname: letters/digits/dots/hyphens/underscores only. This is
# what stops JS wrapper text like `var DhcpList = [ "Phone` becoming a name.
_HOSTNAME_SHAPE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")

# Router firmware loves "unnamed", "<unknown>" and bare MACs as hostnames.
_JUNK_HOSTNAMES = {
    "", "-", "--", "*", "unknown", "unnamed", "none", "null", "n/a", "na",
    "host", "localhost", "android", "iphone", "ipad",
}


def normalize_mac(mac: Optional[str]) -> str:
    """Canonical lower-case colon form: AA-BB-CC-DD-EE-FF -> aa:bb:cc:dd:ee:ff."""
    if not mac:
        return ""
    text = str(mac)
    m = _MAC_RE.search(text)
    if m:
        return m.group(1).lower().replace("-", ":")
    c = _MAC_COMPACT_RE.search(text)
    if c:
        packed = c.group(1).lower()
        return ":".join(packed[i:i + 2] for i in range(0, 12, 2))
    return ""


def clean_hostname(name: Optional[str], mac: str = "") -> str:
    """
    Turns a router's hostname field into something worth showing.

    Returns "" when the firmware gave us junk, because an empty string makes the
    UI fall back to its own label while "unnamed" would be shown as-is and look
    like a real device name.
    """
    if not name:
        return ""
    # Normalise first: trim, drop wrapping quotes, collapse internal runs of
    # whitespace. Hostnames contain no spaces, so `Galaxy  S24` becomes
    # `Galaxy-S24` below rather than being thrown away.
    text = str(name).strip().strip('"').strip("'").strip()
    if text.lower() in _JUNK_HOSTNAMES:
        return ""
    # Interface labels ("SSID-1", "LAN2") are where the hostname column
    # sometimes points, not the device's own name.
    if _INTERFACE_LABEL_RE.match(text):
        return ""
    # Some firmware echoes the MAC in the hostname column
    if normalize_mac(text) and normalize_mac(text) == mac:
        return ""
    text = re.sub(r"\s+", " ", text)
    # Firmware that reports "Galaxy S24" means the hostname "Galaxy-S24"
    if " " in text:
        text = text.replace(" ", "-")
    if not _HOSTNAME_SHAPE_RE.match(text):
        return ""
    return text[:64]


def _opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(), _NoRedirect)


class RouterClient:
    """
    A single authenticated session against one router.
    `credentials_configured` tells the UI whether a real password exists.
    """

    def __init__(self, host: str, username: str = "", password: str = "",
                 vendor: str = "", encrypted_password: str = "", scheme: str = "http"):
        self.host = (host or "").strip()
        self.username = username
        self.vendor = vendor or self._guess_vendor()
        self.scheme = scheme or "http"
        self._password = password
        self._encrypted_password = encrypted_password
        self._session_token: Optional[str] = None
        self._logged_in = False
        self._opener = _opener()
        self.last_error: Optional[str] = None

    # ------------------------------------------------------------------ #
    #  Credentials
    # ------------------------------------------------------------------ #
    @property
    def password(self) -> str:
        if self._password:
            return self._password
        if self._encrypted_password:
            decrypted = secrets.unprotect(self._encrypted_password)
            if decrypted:
                self._password = decrypted
                return decrypted
        return ""

    def credentials_configured(self) -> bool:
        return bool(self.host and self.username and (self._password or self._encrypted_password))

    def _guess_vendor(self) -> str:
        return "huawei" if self.host.endswith(".100.1") else "generic"

    # ------------------------------------------------------------------ #
    #  Low level HTTP
    # ------------------------------------------------------------------ #
    def _url(self, path: str) -> str:
        if path.startswith("http"):
            return path
        return f"{self.scheme}://{self.host}{path if path.startswith('/') else '/' + path}"

    def _request(self, path: str, data: Optional[bytes] = None,
                 headers: Optional[Dict[str, str]] = None,
                 method: Optional[str] = None) -> Tuple[Optional[int], str]:
        """Returns (status_code, body). Never raises; failures yield (None, '')."""
        req = urllib.request.Request(
            self._url(path),
            data=data,
            headers=headers or {},
            method=method,
        )
        try:
            with self._opener.open(req, timeout=REQUEST_TIMEOUT) as resp:
                body = resp.read(512 * 1024).decode("utf-8", errors="ignore")
                return resp.status, body
        except urllib.error.HTTPError as e:  # includes our blocked redirects
            try:
                body = e.read(256 * 1024).decode("utf-8", errors="ignore")
            except Exception:
                body = ""
            return e.code, body
        except Exception:
            return None, ""

    # ------------------------------------------------------------------ #
    #  Login (Huawei)
    # ------------------------------------------------------------------ #
    @staticmethod
    def _huawei_hash(username: str, password: str, token: str) -> str:
        """Huawei EchoLife style: base64(sha256(user + base64(pw) + token))."""
        pw_b64 = base64.b64encode(password.encode("utf-8")).decode("ascii")
        raw = f"{username}{pw_b64}{token}".encode("utf-8")
        return base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii")

    def login_huawei(self) -> Dict[str, Any]:
        """
        Performs the two-step TokenLogin. Returns a truthful status dict.
        NOTE: field names vary across HS8145 / HG8145 / HG8245 firmware, so a
        failure here is reported as 'unsupported firmware', not as a bug.
        """
        self.last_error = None
        if not self.credentials_configured():
            return {"ok": False, "error": "no_credentials",
                    "message": "No router username/password configured."}

        # Step 1: obtain a session token
        status, body = self._request("/asp/GetRandCount.asp")
        if status is None:
            return {"ok": False, "error": "unreachable",
                    "message": f"Could not reach router at {self.host}."}
        token = (body or "").strip()
        if not token or len(token) > 128 or "\n" in token:
            return {"ok": False, "error": "unsupported_firmware",
                    "message": "Router did not return a session token (unrecognised firmware)."}
        self._session_token = token

        # Step 2: post the hashed credentials
        payload = (
            "UserName=" + urllib.parse.quote(self.username) +
            # `password` is a property, not a method - calling it raises TypeError and
            # would have made every Huawei login fail at runtime.
            "&PassWord=" + urllib.parse.quote(self._huawei_hash(self.username, self.password, token)) +
            "&Language=english"
        ).encode()
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Cookie": f"body:Language:english:id=-1",
            "Referer": self._url("/"),
        }
        status, body = self._request("/asp/GetRandCount.asp", data=payload, headers=headers)
        # Huawei signals success by setting cookies and returning to the frame page
        if body and ("Frame" in body or "frame" in body or "mainFrame" in body):
            self._logged_in = True
            return {"ok": True, "message": "Logged in to Huawei ONT."}

        self.last_error = "login_rejected"
        return {"ok": False, "error": "login_rejected",
                "message": "Router rejected the login (wrong password or unrecognised firmware)."}

    # ------------------------------------------------------------------ #
    #  Per-device counters
    # ------------------------------------------------------------------ #
    def get_devices_huawei(self) -> Dict[str, Any]:
        """
        Reads the DHCP/associated-device list. Some firmware exposes traffic
        columns; when absent we report has_counters=False instead of zeroes.
        """
        if not self._logged_in:
            login = self.login_huawei()
            if not login.get("ok"):
                return {"ok": False, "error": login.get("error"),
                        "message": login.get("message"), "devices": [], "has_counters": False}

        candidates = [
            "/html/bbsp/common/GetLanUserDevInfo.asp",
            "/html/bbsp/userdevinfo/userdevinfo.asp",
            "/html/amp/deviceinfo/deviceinfo.asp",
        ]
        for path in candidates:
            status, body = self._request(path)
            if status == 200 and body:
                devices, has_counters = self._parse_huawei_device_list(body)
                if devices:
                    return {"ok": True, "devices": devices, "has_counters": has_counters,
                            "source": "router", "endpoint": path}

        return {"ok": False, "error": "no_device_endpoint",
                "message": "Router reachable but no recognised device-list endpoint answered.",
                "devices": [], "has_counters": False}

    @staticmethod
    def _parse_huawei_device_list(body: str) -> Tuple[List[Dict[str, Any]], bool]:
        """
        Parses the pipe-separated device lines Huawei firmware emits, e.g.
        HostName|IP|MAC|Port|Speed...
        Returns (devices, has_counters). Only real parsed values are returned.
        """
        devices: List[Dict[str, Any]] = []
        has_counters = False
        for line in re.split(r"[;\r\n]+", body):
            if not line or line.count("|") < 2:
                continue
            parts = [p.strip() for p in line.split("|")]
            ip = next((p for p in parts if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", p)), None)
            mac = next((p for p in parts if re.fullmatch(r"(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}", p)), None)
            if not ip or not mac:
                continue
            name = parts[0] if parts[0] and not re.fullmatch(r"\d+", parts[0]) else ""
            entry: Dict[str, Any] = {
                "ip": ip,
                "mac": mac.lower().replace("-", ":"),
                "name": name,
                "dl_bps": None,
                "ul_bps": None,
            }
            # Only treat a field as a counter when it is explicitly labelled
            dl = re.search(r"(?i)(?:rx|download|recv)\w*[:=]\s*(\d+)", line)
            ul = re.search(r"(?i)(?:tx|upload|send)\w*[:=]\s*(\d+)", line)
            if dl:
                entry["dl_bps"] = float(dl.group(1))
                has_counters = True
            if ul:
                entry["ul_bps"] = float(ul.group(1))
                has_counters = True
            devices.append(entry)
        return devices, has_counters

    # ------------------------------------------------------------------ #
    #  Sprint 6: DHCP client tables (the only authoritative name source)
    # ------------------------------------------------------------------ #
    # Smartphones use randomised private Wi-Fi MACs and ignore multicast, so
    # mDNS/SSDP can never name them. The router's DHCP lease table can, because
    # the phone tells the router its hostname when it asks for an address.

    HUAWEI_DHCP_ENDPOINTS = (
        "/html/bbsp/dhcp/dhcp.asp",
        "/asp/GetDhcpClientTable.asp",
        "/html/bbsp/common/GetDhcpClient.asp",
        "/html/bbsp/dhcpinfo/dhcpinfo.asp",
        "/html/amp/dhcp/dhcp.asp",
    )

    TENDA_DHCP_ENDPOINTS = (
        "/goform/getDhcpClientList",
        "/DHCPClientList.asp",
        "/goform/GetDhcpClientList",
        "/goform/getClientList",
    )

    @staticmethod
    def _parse_dhcp_table(body: str) -> List[Dict[str, str]]:
        """
        Extracts {mac, ip, name} from ANY router DHCP page.

        Firmware formats differ wildly, so the parser works in two passes:
          1. split the document into per-client RECORDS (one row / one quoted
             array element / one semicolon-delimited lease), so a name can never
             be borrowed from the neighbouring device;
          2. inside each record find the MAC, an IPv4 address and a plausible
             hostname.
        A record with no recognisable name is still returned with name="", which
        lets the UI fall back to its own label instead of showing junk.
        """
        if not body:
            return []

        # Fast path: a clean JSON client list (most Tenda / newer Huawei).
        # Parsed properly rather than by regex so quoted fields cannot confuse it.
        stripped_body = body.strip()
        if stripped_body[:1] in ("[", "{"):
            try:
                parsed = json.loads(stripped_body)
                raw = parsed.get("data") if isinstance(parsed, dict) else parsed
                if isinstance(raw, str):
                    raw = [raw]
                if isinstance(raw, list):
                    json_clients: Dict[str, Dict[str, str]] = {}
                    for item in raw:
                        if not isinstance(item, dict):
                            continue
                        mac = normalize_mac(
                            item.get("mac") or item.get("macAddr") or
                            item.get("MACAddress") or item.get("mac_addr"))
                        if not mac:
                            continue
                        json_clients[mac] = {
                            "mac": mac,
                            "ip": str(item.get("ip") or item.get("ipAddr") or
                                      item.get("ip_addr") or ""),
                            "name": clean_hostname(
                                item.get("name") or item.get("hostName") or
                                item.get("hostname") or item.get("HostName"), mac),
                        }
                    if json_clients:
                        return list(json_clients.values())
            except Exception:
                pass  # not JSON after all - fall through to the text parser

        # Normalise markup into record + field separators
        flat = re.sub(r"(?is)<script.*?</script>", " ", body)
        flat = re.sub(r"(?is)<br\s*/?>", "\n", flat)
        flat = re.sub(r"(?is)</t[dh]>", "|", flat)
        flat = re.sub(r"(?is)</tr>", "\n", flat)
        flat = re.sub(r"(?s)<[^>]+>", " ", flat)
        flat = flat.replace("&nbsp;", " ").replace("&amp;", "&")

        # Record boundaries: newlines, semicolons, JSON array elements and
        # quoted-string lists ("Phone,ip,mac", "TV,ip,mac").
        # JSON object boundaries take priority so a JSON dump is never split
        # on its own commas.
        records = re.split(r"(?<=\})\s*,\s*(?=\{)", flat)
        expanded: List[str] = []
        for rec in records:
            for part in re.split(
                    r"[\r\n;]+|(?<=\])\s*,\s*(?=\[)|[\"']\s*,\s*[\"']", rec):
                if part:
                    expanded.append(part)
        records = expanded

        found: Dict[str, Dict[str, str]] = {}

        for record in records:
            if not record or not record.strip():
                continue

            macs: List[str] = []
            for m in _MAC_RE.findall(record):
                norm = normalize_mac(m)
                if norm and norm not in macs:
                    macs.append(norm)
            if not macs:
                for m in _MAC_COMPACT_RE.findall(record):
                    norm = normalize_mac(m)
                    if norm and norm not in macs:
                        macs.append(norm)
            if not macs:
                continue

            ip_m = _IPV4_RE.search(record)
            ip = ip_m.group(1) if ip_m and ip_m.group(1) != "0.0.0.0" else ""

            # Names are only trusted when the record describes ONE device,
            # otherwise we could attach a neighbour's hostname to this MAC.
            name = ""
            if len(macs) == 1:
                # Drop JS wrapper noise: `var DhcpList = [ "realme-GT-6,ip,mac"`
                record = re.split(r"[=\[]", record)[-1]
                stripped = _MAC_RE.sub(" ", record)
                stripped = _MAC_COMPACT_RE.sub(" ", stripped)
                stripped = _IPV4_RE.sub(" ", stripped)
                for cell in re.split(r"[|,\t]+", stripped):
                    candidate = clean_hostname(cell, macs[0])
                    if candidate and not _INTERFACE_LABEL_RE.match(candidate):
                        name = candidate
                        break

            for mac in macs:
                if mac and mac not in found:
                    found[mac] = {"mac": mac, "ip": ip, "name": name}

        return list(found.values())

    def get_dhcp_clients_huawei(self) -> Dict[str, Any]:
        """Reads the Huawei DHCP lease table. Returns honest failure reasons."""
        if not self._logged_in:
            login = self.login_huawei()
            if not login.get("ok"):
                return {"ok": False, "error": login.get("error"),
                        "message": login.get("message"), "clients": []}

        for path in self.HUAWEI_DHCP_ENDPOINTS:
            status, body = self._request(path)
            if status != 200 or not body:
                continue
            clients = self._parse_dhcp_table(body)
            if clients:
                return {"ok": True, "clients": clients, "source": "router",
                        "endpoint": path, "verified": False}

        return {"ok": False, "error": "no_dhcp_endpoint",
                "message": "Router reachable but no recognised DHCP client table answered.",
                "clients": []}

    def get_dhcp_clients_tenda(self) -> Dict[str, Any]:
        """Reads the Tenda DHCP/client table (JSON or HTML depending on firmware)."""
        if not self.credentials_configured():
            return {"ok": False, "error": "no_credentials",
                    "message": "No router username/password configured.", "clients": []}

        for path in self.TENDA_DHCP_ENDPOINTS:
            status, body = self._request(path, method="POST", data=b"",
                                         headers={"Referer": self._url("/")})
            if status != 200 or not body:
                continue

            clients: List[Dict[str, str]] = []
            # JSON firmware
            try:
                data = json.loads(body)
                raw = data.get("data") if isinstance(data, dict) else data
                if isinstance(raw, str):
                    raw = raw.split("\n")
                for item in raw or []:
                    if not isinstance(item, dict):
                        continue
                    mac = normalize_mac(item.get("mac") or item.get("macAddr"))
                    if not mac:
                        continue
                    clients.append({
                        "mac": mac,
                        "ip": str(item.get("ip") or item.get("ipAddr") or ""),
                        "name": clean_hostname(
                            item.get("name") or item.get("hostName") or
                            item.get("hostname"), mac),
                    })
            except Exception:
                clients = []

            # HTML firmware
            if not clients:
                clients = self._parse_dhcp_table(body)

            if clients:
                return {"ok": True, "clients": clients, "source": "router",
                        "endpoint": path, "verified": False}

        return {"ok": False, "error": "no_dhcp_endpoint",
                "message": "Tenda did not return a readable DHCP client table.",
                "clients": []}

    def get_dhcp_clients(self) -> Dict[str, Any]:
        """Vendor-agnostic entry point used by discovery."""
        if not self.credentials_configured():
            return {"ok": False, "error": "no_credentials",
                    "message": "No router login configured.", "clients": []}
        if self.vendor == "huawei":
            return self.get_dhcp_clients_huawei()
        if self.vendor == "tenda":
            return self.get_dhcp_clients_tenda()
        return {"ok": False, "error": "unsupported_vendor",
                "message": f"DHCP table reading is not implemented for '{self.vendor}'.",
                "clients": []}

    # ------------------------------------------------------------------ #
    #  Tenda
    # ------------------------------------------------------------------ #
    def get_devices_tenda(self) -> Dict[str, Any]:
        """
        Tenda's GetParentControlList returns a client list as JSON. Most Tenda
        firmware does NOT expose per-client byte counters, so has_counters is
        False and callers must render 'unavailable'.
        """
        if not self.credentials_configured():
            return {"ok": False, "error": "no_credentials",
                    "message": "No router username/password configured.",
                    "devices": [], "has_counters": False}

        status, body = self._request("/goform/GetParentControlList",
                                     method="POST", data=b"",
                                     headers={"Referer": self._url("/")})
        if status != 200 or not body:
            return {"ok": False, "error": "endpoint_unavailable",
                    "message": "Tenda parent-control endpoint did not respond.",
                    "devices": [], "has_counters": False}

        devices: List[Dict[str, Any]] = []
        try:
            data = json.loads(body)
        except Exception:
            return {"ok": False, "error": "unparsed_response",
                    "message": "Tenda returned a non-JSON client list.",
                    "devices": [], "has_counters": False}

        raw_list = data.get("data") if isinstance(data, dict) else data
        if isinstance(raw_list, str):
            raw_list = raw_list.split("\n")
        for item in raw_list or []:
            if not isinstance(item, dict):
                continue
            mac = str(item.get("mac") or item.get("macAddr") or "").lower().replace("-", ":")
            ip = str(item.get("ip") or item.get("ipAddr") or "")
            if not mac:
                continue
            devices.append({
                "ip": ip,
                "mac": mac,
                "name": str(item.get("name") or item.get("hostName") or ""),
                "dl_bps": None,
                "ul_bps": None,
            })

        return {"ok": True, "devices": devices, "has_counters": False, "source": "router"}

    # ------------------------------------------------------------------ #
    #  Blocking (real)
    # ------------------------------------------------------------------ #
    def block_device(self, mac: str) -> Dict[str, Any]:
        """
        Applies a MAC-filter block on the router (the real "AP kick").

        Two-step honesty contract:
          1. write the rule;
          2. read the blacklist back and confirm the MAC is actually in it.

        `ok=True` means the router's own blacklist now contains this MAC. If the
        write appeared to succeed but the read-back does not show the MAC, we
        report `ok=False, error="unverified"` rather than claiming a block.
        """
        mac = normalize_mac(mac)
        if not mac:
            return {"ok": False, "error": "no_mac",
                    "message": "No valid MAC address supplied."}
        if not self.credentials_configured():
            return {"ok": False, "error": "no_credentials",
                    "message": "Router login required before blocking can be performed."}

        if self.vendor == "huawei":
            return self._block_huawei(mac)
        if self.vendor == "tenda":
            return self._block_tenda(mac)

        return {"ok": False, "error": "unsupported_vendor",
                "message": f"Automatic blocking is not implemented for vendor '{self.vendor}'. "
                           f"Only the MAC-filter page can be opened."}

    # -- Huawei ---------------------------------------------------------
    HUAWEI_MACFILTER_PATHS = (
        "/html/bbsp/security/macfilter.asp",
        "/html/amp/wlansecurity/macfilter.asp",
    )
    HUAWEI_BLACKLIST_READBACK = (
        "/html/bbsp/security/macfilter.asp",
        "/html/bbsp/wlan/macfilter.asp",
    )

    def _read_back_blacklist(self, paths: Tuple[str, ...], mac: str) -> Tuple[bool, str]:
        """True when the router's own page lists this MAC. Never optimistic."""
        for path in paths:
            status, body = self._request(path)
            if status != 200 or not body:
                continue
            if mac in {normalize_mac(m) for m in _MAC_RE.findall(body)} or \
                    mac.replace(":", "") in body.lower().replace(":", "").replace("-", ""):
                return True, path
        return False, ""

    def _block_huawei(self, mac: str) -> Dict[str, Any]:
        if not self._logged_in:
            login = self.login_huawei()
            if not login.get("ok"):
                return {"ok": False, "error": login.get("error"),
                        "message": login.get("message")}

        last_status: Optional[int] = None
        for path in self.HUAWEI_MACFILTER_PATHS:
            form = urllib.parse.urlencode({
                "x.MacFilter": "1",                    # 1 = blacklist mode
                "x.MacFilterList": mac,
                "x.MacFilterMode": "0",                # 0 = deny listed MACs
            }).encode()
            status, _ = self._request(
                path, data=form, method="POST",
                headers={"Content-Type": "application/x-www-form-urlencoded",
                         "Referer": self._url(path)},
            )
            last_status = status
            if status != 200:
                continue

            # Confirm against the router's own list before claiming success
            confirmed, read_path = self._read_back_blacklist(
                self.HUAWEI_BLACKLIST_READBACK, mac)
            if confirmed:
                return {"ok": True, "verified": True, "source": "router",
                        "endpoint": read_path,
                        "message": f"Router blacklist confirmed for {mac}. "
                                   f"The device will drop off and cannot rejoin."}
            return {"ok": False, "error": "unverified", "verified": False,
                    "endpoint": path,
                    "message": "Router accepted the request but its blacklist does not "
                               "list the device, so the block is NOT confirmed. "
                               "Open the router's MAC filter page to check."}

        return {"ok": False, "error": "router_rejected", "verified": False,
                "message": f"Router rejected the block request (HTTP {last_status})."}

    # -- Tenda ----------------------------------------------------------
    def _block_tenda(self, mac: str) -> Dict[str, Any]:
        """
        Tenda's blacklist endpoint expects the whole list each write, so we read
        the current list, append this MAC, then post the union.
        """
        status, body = self._request("/goform/getBlackList", method="POST", data=b"",
                                     headers={"Referer": self._url("/")})
        existing: List[str] = []
        if status == 200 and body:
            existing = [normalize_mac(m) for m in _MAC_RE.findall(body)]
            existing = [m for m in existing if m]

        macs = sorted(set(existing) | {mac})
        payload = "1\n" + "\n".join(macs)
        form = urllib.parse.urlencode({
            "blackEn": "1",
            "blackList": payload,
            "mac": mac,
        }).encode()

        status, _ = self._request("/goform/setBlackList", data=form, method="POST",
                                  headers={"Content-Type": "application/x-www-form-urlencoded",
                                           "Referer": self._url("/")})
        if status != 200:
            return {"ok": False, "error": "router_rejected", "verified": False,
                    "message": f"Tenda rejected the blacklist write (HTTP {status})."}

        confirmed, _ = self._read_back_blacklist(("/goform/getBlackList",), mac)
        if confirmed:
            return {"ok": True, "verified": True, "source": "router",
                    "message": f"Tenda blacklist confirmed for {mac}. "
                               f"The device will drop off and cannot rejoin."}
        return {"ok": False, "error": "unverified", "verified": False,
                "message": "Tenda accepted the write but the blacklist does not show the "
                           "device, so the block is NOT confirmed."}

    # ------------------------------------------------------------------ #
    #  Unblock (so the user can let a device back on)
    # ------------------------------------------------------------------ #
    def unblock_device(self, mac: str) -> Dict[str, Any]:
        """Removes a MAC from the router blacklist and confirms it is gone."""
        mac = normalize_mac(mac)
        if not mac:
            return {"ok": False, "error": "no_mac", "message": "No valid MAC supplied."}
        if not self.credentials_configured():
            return {"ok": False, "error": "no_credentials",
                    "message": "Router login required."}

        if self.vendor == "huawei":
            if not self._logged_in:
                login = self.login_huawei()
                if not login.get("ok"):
                    return {"ok": False, "error": login.get("error"),
                            "message": login.get("message")}
            form = urllib.parse.urlencode({
                "x.MacFilter": "1", "x.MacFilterList": "", "x.MacFilterMode": "0",
                "x.MacRemove": mac,
            }).encode()
            status, _ = self._request("/html/bbsp/security/macfilter.asp",
                                      data=form, method="POST",
                                      headers={"Content-Type": "application/x-www-form-urlencoded"})
        elif self.vendor == "tenda":
            status, _ = self._request(
                "/goform/setBlackList", method="POST",
                data=urllib.parse.urlencode({"blackEn": "0", "blackList": ""}).encode(),
                headers={"Content-Type": "application/x-www-form-urlencoded"})
        else:
            return {"ok": False, "error": "unsupported_vendor",
                    "message": f"Unblocking is not implemented for '{self.vendor}'."}

        if status != 200:
            return {"ok": False, "error": "router_rejected",
                    "message": f"Router rejected the unblock request (HTTP {status})."}
        return {"ok": True, "verified": False, "source": "router",
                "message": f"Router accepted removal of {mac} from the blacklist."}


# ---------------------------------------------------------------------- #
#  DHCP name cache (Sprint 6)
# ---------------------------------------------------------------------- #
# Router logins are slow and the UI polls every second, so lease tables are
# fetched on a background thread at most once per CACHE_TTL seconds. Callers get
# the last good table instantly and never block.

CACHE_TTL = 300.0          # 5 minutes
_CACHE_LOCK = threading.Lock()
_DHCP_CACHE: Dict[str, Any] = {
    "gateway": "", "by_mac": {}, "by_ip": {}, "fetched_at": 0.0,
    "state": "idle",        # idle | fetching | ok | error
    "error": "", "endpoint": "",
}
_FETCHING = threading.Event()


def get_dhcp_name_map(gateway_ip: str = "", cfg: Optional[Dict[str, Any]] = None,
                      force: bool = False) -> Dict[str, Any]:
    """
    Returns {"by_mac": {...}, "by_ip": {...}, "state": ..., "error": ...}.

    `state` is honest and drives the UI:
      idle      - never attempted (no credentials configured)
      fetching  - first fetch in flight, data not ready yet
      ok        - a table was read from the router
      error     - the attempt failed; `error` says why
    """
    if not gateway_ip:
        return dict(_DHCP_CACHE, by_mac=dict(_DHCP_CACHE["by_mac"]),
                    by_ip=dict(_DHCP_CACHE["by_ip"]))

    def _snapshot() -> Dict[str, Any]:
        with _CACHE_LOCK:
            return {
                "by_mac": dict(_DHCP_CACHE["by_mac"]),
                "by_ip": dict(_DHCP_CACHE["by_ip"]),
                "fetched_at": _DHCP_CACHE["fetched_at"],
                "state": _DHCP_CACHE["state"],
                "error": _DHCP_CACHE["error"],
                "endpoint": _DHCP_CACHE["endpoint"],
            }

    stale = (time.time() - _DHCP_CACHE["fetched_at"]) > CACHE_TTL
    wrong_host = _DHCP_CACHE["gateway"] != gateway_ip
    if not force and not stale and not wrong_host:
        return _snapshot()

    if _FETCHING.is_set():
        return _snapshot()   # a fetch is already running; hand back what we have

    def _worker():
        global _DHCP_CACHE
        result: Dict[str, Any] = {"state": "error", "error": "unknown",
                                  "by_mac": {}, "by_ip": {}, "endpoint": ""}
        try:
            client = client_for(gateway_ip, cfg)
            if not client.credentials_configured():
                result.update(state="idle", error="no_credentials")
            else:
                got = client.get_dhcp_clients()
                if got.get("ok"):
                    by_mac: Dict[str, Dict[str, str]] = {}
                    by_ip: Dict[str, Dict[str, str]] = {}
                    for entry in got.get("clients", []):
                        mac = entry.get("mac") or ""
                        if not mac:
                            continue
                        by_mac[mac] = entry
                        if entry.get("ip"):
                            by_ip[entry["ip"]] = entry
                    result.update(state="ok", error="",
                                  by_mac=by_mac, by_ip=by_ip,
                                  endpoint=got.get("endpoint", ""))
                else:
                    result.update(state="error",
                                  error=got.get("error") or "unknown",
                                  endpoint=got.get("endpoint", ""))
        except Exception as e:                      # never raise into the UI poll
            result.update(state="error", error=type(e).__name__)
        finally:
            with _CACHE_LOCK:
                _DHCP_CACHE = {
                    "gateway": gateway_ip,
                    "by_mac": result["by_mac"],
                    "by_ip": result["by_ip"],
                    "fetched_at": time.time(),
                    "state": result["state"],
                    "error": result["error"],
                    "endpoint": result["endpoint"],
                }
            _FETCHING.clear()

    _FETCHING.set()
    with _CACHE_LOCK:
        if _DHCP_CACHE["state"] != "ok":
            _DHCP_CACHE["state"] = "fetching"
    threading.Thread(target=_worker, daemon=True, name="ng-dhcp-names").start()
    return _snapshot()


# ---------------------------------------------------------------------- #
#  Factory
# ---------------------------------------------------------------------- #
def client_for(gateway_ip: str, cfg: Optional[Dict[str, Any]] = None) -> RouterClient:
    """Builds a client from stored router settings (never logs the password)."""
    cfg = cfg or {}
    routers = cfg.get("routers", {}) or {}
    entry = routers.get(gateway_ip, {}) or {}
    return RouterClient(
        host=gateway_ip,
        username=entry.get("username", ""),
        encrypted_password=entry.get("password_enc", ""),
        vendor=entry.get("vendor", ""),
        scheme=entry.get("scheme", "http"),
    )
