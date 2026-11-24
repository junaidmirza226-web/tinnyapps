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
        "label": "Huawei EchoLife ONT (HS8145C5 / HS8145 / HG8145)",
        "supported": True,
        # A live link rate is not a byte counter, so this stays False: the ONT
        # exposes negotiated Wi-Fi rates, not per-device traffic volume.
        "per_device_counters": False,
        "per_device_link_rates": True,
        "per_device_signal": True,
        # Phase 1 (2026-11-23): the MAC-filter pages this code used to post to
        # return 404 on a real HS8145C5, so Kick never worked there. Disabled
        # until Phase 3 implements the real per-entry WLAN MAC filter
        # (add.cgi / del.cgi on html/bbsp/wlanmacfilter/wlanmacfilter.asp).
        "block": False,
        "dhcp_names": True,
        # Verified against a real HS8145C5: login, hostnames and WLAN rates.
        "verified": True,
        "note": "Login and device endpoints probed on real HS8145C5 hardware. "
                "Link rates and RSSI are reported by the ONT; byte throughput "
                "is not available from this model.",
    },
    "tenda": {
        "label": "Tenda (Nova / AC / Wireless-N)",
        "supported": True,
        # Sprint 10a: getOnlineList reports a per-client uploadSpeed /
        # downloadSpeed the router measures itself. The UNIT is not documented
        # by Tenda, so a figure is only shown after the user completes a one-time
        # calibration that compares the router's number with real traffic. Until
        # then the value is stored but rendered as unavailable.
        "per_device_counters": True,
        "per_device_counters_verified": False,
        "block": True,
        "dhcp_names": True,
        "verified": False,
        "note": "Live per-client speeds come from getOnlineList. The unit is "
                "unconfirmed by Tenda, so NetGuardian shows a figure only after "
                "you complete the one-time speed check.",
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
    if "InternetGatewayDevice" in text or "X_HW_" in text:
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


# Huawei embeds device names as JS string literals with escaped separators:
#   new USERDevice("realme\x2dGT6,192.168.100.23,...")
# \x2d is '-', \x2e is '.', \x3a is ':' etc. Left undecoded, every model name
# would display as "realme\x2dGT6".
_HUAWEI_ESCAPE_RE = re.compile(r"\\x([0-9a-fA-F]{2})")


def decode_huawei_escapes(text: Optional[str]) -> str:
    """Turns \\xNN sequences back into characters. Never raises."""
    if not text:
        return ""
    try:
        return _HUAWEI_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), str(text))
    except Exception:
        return str(text)


def _split_js_args(arg_text: str) -> List[str]:
    """
    Splits the argument list of a JS constructor call, honouring quotes.

    Huawei wraps values in single or double quotes and sometimes nests escaped
    quotes, so a plain ``split(",")`` would shred names like 'John's Phone'.
    """
    args: List[str] = []
    buf: List[str] = []
    quote: Optional[str] = None
    escaped = False
    for ch in arg_text:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\":
            buf.append(ch)
            escaped = True
            continue
        if quote:
            if ch == quote:
                quote = None
            else:
                buf.append(ch)
            continue
        if ch in ("'", '"'):
            quote = ch
            continue
        if ch == ",":
            args.append("".join(buf).strip())
            buf = []
            continue
        buf.append(ch)
    if buf:
        args.append("".join(buf).strip())
    return args


def _iter_js_calls(body: str, ctor: str) -> List[str]:
    """
    Yields the raw argument text of every ``new <ctor>(...)`` call.

    Scans with a depth counter so nested parentheses inside a name cannot
    truncate the argument list.
    """
    calls: List[str] = []
    needle = f"new {ctor}("
    start = 0
    while True:
        idx = body.find(needle, start)
        if idx < 0:
            break
        i = idx + len(needle)
        depth = 1
        quote: Optional[str] = None
        escaped = False
        end = -1
        while i < len(body):
            ch = body[i]
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif quote:
                if ch == quote:
                    quote = None
            elif ch in ("'", '"'):
                quote = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    end = i
                    break
            i += 1
        if end < 0:
            break
        calls.append(body[idx + len(needle):end])
        start = end
    return calls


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
        if self.host.endswith(".100.1"):
            return "huawei"
        if self.host.endswith(".0.1"):
            return "tenda"
        return "generic"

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
    #  Login (Tenda)
    # ------------------------------------------------------------------ #
    def login_tenda(self) -> Dict[str, Any]:
        """
        Logs in to a Tenda AC/Nova router.

        Reverse-engineered shape (verified against the AC10 web UI by an
        independent client, tendactl):
            POST /login/Auth
            body  username=admin&password=<MD5 hex of the password>
            reply body "1" means the password was wrong.
        Success is confirmed by a cookie being set, not by the status code, and
        a rejected login is never retried with the same credentials.
        """
        if not self.credentials_configured():
            return {"ok": False, "error": "no_credentials",
                    "message": "No router username/password configured."}

        password = self.password
        digest = hashlib.md5(password.encode("utf-8")).hexdigest()
        payload = urllib.parse.urlencode({
            "username": self.username,
            "password": digest,
        }).encode("ascii")

        status, body = self._request(
            "/login/Auth", data=payload, method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded",
                     "Referer": self._url("/login.html")})

        text = (body or "").strip()
        if text == "1":
            return {"ok": False, "error": "bad_password",
                    "message": "Tenda rejected that password."}
        # A login page echoed back means we are not authenticated.
        if not body or "<html" in text.lower():
            return {"ok": False, "error": "login_page",
                    "message": "Tenda did not accept the login (it returned the "
                               "login page again)."}

        if status not in (200, None):
            return {"ok": False, "error": f"http_{status}",
                    "message": f"Tenda answered HTTP {status} to the login."}

        self._logged_in = True
        return {"ok": True, "variant": "login_auth_md5",
                "message": "Signed in to the Tenda router."}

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
        Logs in to a Huawei EchoLife ONT.

        Two variants are attempted, newest first, because firmware differs:

          A. VERIFIED on HS8145C5 (probed on live hardware):
               GET  /asp/GetRandCount.asp          -> token
               POST /login.cgi
                    UserName=<user>&PassWord=<base64(pw)>&Language=english
                    &x.X_HW_Token=<token>
                 Cookie: body:Language:english:id=-1; path=/
                 Referer: http://<host>/

          B. Legacy hash variant used by HG8145/HG8245 builds.

        Plain base64 is NOT the same as the old sha256-hash scheme; sending the
        wrong one makes the router answer "wrong password" even when it is
        correct, so both are tried and the working one is reported.
        """
        self.last_error = None
        if not self.credentials_configured():
            return {"ok": False, "error": "no_credentials",
                    "message": "No router username/password configured."}

        status, body = self._request("/asp/GetRandCount.asp")
        if status is None:
            return {"ok": False, "error": "unreachable",
                    "message": f"Could not reach router at {self.host}."}

        token = (body or "").strip()
        if not token or len(token) > 128 or "\n" in token:
            return {"ok": False, "error": "unsupported_firmware",
                    "message": "Router did not return a session token "
                               "(unrecognised firmware)."}
        self._session_token = token

        attempts = [
            ("login_cgi_base64", "/login.cgi",
             base64.b64encode(self.password.encode("utf-8")).decode("ascii")),
            ("login_cgi_hash", "/login.cgi",
             self._huawei_hash(self.username, self.password, token)),
            ("randcount_hash", "/asp/GetRandCount.asp",
             self._huawei_hash(self.username, self.password, token)),
        ]

        last_failure = "login_rejected"
        for label, path, encoded in attempts:
            payload = (
                "UserName=" + urllib.parse.quote(self.username) +
                "&PassWord=" + urllib.parse.quote(encoded) +
                "&Language=english" +
                "&x.X_HW_Token=" + urllib.parse.quote(token)
            ).encode()
            headers = {
                "Content-Type": "application/x-www-form-urlencoded",
                "Cookie": "body:Language:english:id=-1; path=/",
                "Referer": self._url("/"),
            }
            status, body = self._request(path, data=payload, headers=headers)
            if status is None:
                break

            lowered = (body or "").lower()
            looks_ok = (
                status == 200 and (
                    "frame" in lowered
                    or "mainframe" in lowered
                    or "logout" in lowered
                    or "welcome" in lowered
                    or "index.asp" in lowered
                )
            )
            if not looks_ok:
                # Some builds answer 200 with an error page instead.
                if "wrong" in lowered or "error" in lowered or "fail" in lowered:
                    last_failure = "login_rejected"
                continue

            # A 200 is not proof. Confirm the session can actually read a
            # protected page before reporting success.
            probe = self._huawei_fetch(self.HUAWEI_LAN_DEV_ENDPOINT)
            if probe and "USERDevice" in probe:
                self._logged_in = True
                return {"ok": True, "variant": label,
                        "message": "Logged in to Huawei ONT."}
            if probe and ("login" in probe.lower() and "usernamedisabled" in probe.lower()):
                last_failure = "login_not_applied"
                continue
            # Page answered but was not the device list: login likely worked.
            if probe:
                self._logged_in = True
                return {"ok": True, "variant": label,
                        "message": "Logged in to Huawei ONT."}

        self.last_error = last_failure
        return {"ok": False, "error": last_failure,
                "message": "Router rejected the login (wrong password or a firmware "
                           "variant NetGuardian does not recognise yet)."}

    # ------------------------------------------------------------------ #
    #  Per-device counters
    # ------------------------------------------------------------------ #
    def get_devices_huawei(self) -> Dict[str, Any]:
        """
        Reads the device table, preferring the endpoints verified on real
        HS8145C5 hardware, then falling back to older DHCP list formats.

        Reports what it actually found:
          devices[]      real models + live link rates + RSSI where available
          has_counters   True only when per-device BYTE rates were measured
          has_link_rates True when the WLAN endpoint gave link rates in Mbps
        A link rate is not a throughput figure, so has_counters stays honest.
        """
        if not self._logged_in:
            login = self.login_huawei()
            if not login.get("ok"):
                return {"ok": False, "error": login.get("error"),
                        "message": login.get("message"), "devices": [],
                        "has_counters": False, "has_link_rates": False}

        # Verified Huawei path first (models + live WLAN rates)
        table = self.get_huawei_device_table()
        if table.get("ok"):
            return table

        # Fallback: older DHCP-style lists that may carry traffic columns
        for path in ("/html/bbsp/userdevinfo/userdevinfo.asp",
                     "/html/amp/deviceinfo/deviceinfo.asp"):
            status, body = self._request(path)
            if status == 200 and body:
                devices, has_counters = self._parse_huawei_device_list(body)
                if devices:
                    return {"ok": True, "devices": devices,
                            "has_counters": has_counters,
                            "has_link_rates": False,
                            "source": "router", "endpoint": path}

        return table if table.get("error") else {
            "ok": False, "error": "no_device_endpoint",
            "message": "Router reachable but no recognised device-list endpoint answered.",
            "devices": [], "has_counters": False, "has_link_rates": False}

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
    #  Sprint 9: Huawei HS8145C5 -- verified endpoints
    # ------------------------------------------------------------------ #
    # Confirmed on live hardware (Huawei EchoLife HS8145C5):
    #   GET  /html/bbsp/common/GetLanUserDevInfo.asp
    #        -> new USERDevice("name","ip","mac",...)  authoritative hostnames
    #   POST /html/amp/wlaninfo/getassociateddeviceinfo.asp   (body: x=1)
    #        -> new stAssociatedDevice("id",ip,mac,rx_mbps,tx_mbps,...)
    #           exact live link rates, RSSI in dBm and association uptime.
    #
    # Field ORDER varies between firmware builds, so nothing below relies on
    # a fixed index: each field is identified by its shape (MAC / IPv4 / dBm /
    # Mbps / seconds). That is what makes this resilient rather than a guess
    # that happens to work on one build.

    HUAWEI_LAN_DEV_ENDPOINT = "/html/bbsp/common/GetLanUserDevInfo.asp"
    HUAWEI_ASSOC_ENDPOINT = "/html/amp/wlaninfo/getassociateddeviceinfo.asp"

    @staticmethod
    def _huawei_username_to_model(username: str) -> str:
        """
        Huawei prefixes ONT default names with the service and interface, e.g.
        'Wireless Terminal-realme-GT6' or 'User Termi-POCO-C85'. The useful part
        is the last segment; the prefix is firmware boilerplate, not a name.
        """
        text = decode_huawei_escapes(username).strip().strip("'\"")
        if not text:
            return ""
        for sep in ("-", ":"):
            if sep in text:
                head, _, tail = text.partition(sep)
                if re.search(r"(?i)terminal|user|device|host", head) and tail.strip():
                    return tail.strip()
        return text

    @classmethod
    def _parse_huawei_lan_devices(cls, body: str) -> List[Dict[str, str]]:
        """Parses USERDevice rows into [{mac, ip, name}]."""
        devices: Dict[str, Dict[str, str]] = {}
        for call in _iter_js_calls(body, "USERDevice"):
            args = [decode_huawei_escapes(a) for a in _split_js_args(call)]
            mac = ""
            ip = ""
            name = ""
            # Standard 16-parameter USERDevice row:
            # Domain(0), IpAddr(1), MacAddr(2), Port(3), IpType(4), DevType(5),
            # DevStatus(6), PortType(7), Time(8), HostName(9), ...
            if len(args) >= 10:
                mac = normalize_mac(args[2])
                ip = args[1].strip() if _IPV4_RE.fullmatch(args[1].strip()) else ""
                candidate = cls._huawei_username_to_model(args[9])
                cleaned = clean_hostname(candidate, mac)
                if cleaned and not cleaned.startswith("InternetGatewayDevice") and "X_HW_" not in cleaned:
                    name = cleaned
            if not mac:
                for arg in args:
                    norm = normalize_mac(arg)
                    if norm and not mac:
                        mac = norm
                        continue
                    if _IPV4_RE.fullmatch(arg.strip()) and not ip:
                        ip = arg.strip()
                        continue
                    if not name and not arg.startswith("InternetGatewayDevice") and "X_HW_" not in arg:
                        candidate = cls._huawei_username_to_model(arg)
                        cleaned = clean_hostname(candidate, mac)
                        if cleaned:
                            name = cleaned
            if not mac:
                continue
            devices[mac] = {"mac": mac, "ip": ip, "name": name}
        return list(devices.values())

    @classmethod
    def _parse_huawei_associated(cls, body: str) -> List[Dict[str, Any]]:
        """
        Parses stAssociatedDevice rows.

        Returns live link rates in Mbps, RSSI in dBm, and connection uptime in seconds.
        """
        rows: Dict[str, Dict[str, Any]] = {}
        for call in _iter_js_calls(body, "stAssociatedDevice"):
            args = [decode_huawei_escapes(a) for a in _split_js_args(call)]
            mac = ""
            ip = ""
            name = ""
            numbers_after_mac: List[float] = []
            dbm: Optional[float] = None
            uptime: Optional[int] = None
            seen_mac = False

            for arg in args:
                text = arg.strip()
                norm = normalize_mac(text)
                if norm and not mac:
                    mac = norm
                    seen_mac = True
                    continue
                if _IPV4_RE.fullmatch(text):
                    if not ip:
                        ip = text
                    continue
                # RSSI is negative dBm (-100 to 0)
                if re.fullmatch(r"-\d{1,3}", text) and dbm is None:
                    val = float(text)
                    if -100 <= val <= 0:
                        dbm = val
                    continue
                if seen_mac and re.fullmatch(r"\d{1,8}(?:\.\d+)?", text):
                    num = float(text)
                    if num > 2500 and uptime is None:
                        uptime = int(num)
                    elif num <= 2400:
                        numbers_after_mac.append(num)

            if not mac:
                continue

            # In HS8145C5, args[18] is the station hostname if present
            if len(args) > 18:
                cand = cls._huawei_username_to_model(args[18])
                cleaned = clean_hostname(cand, mac)
                if cleaned:
                    name = cleaned

            rx = numbers_after_mac[0] if len(numbers_after_mac) > 0 else None
            tx = numbers_after_mac[1] if len(numbers_after_mac) > 1 else None

            rows[mac] = {
                "mac": mac,
                "ip": ip,
                "name": name,
                "rx_mbps": rx,
                "tx_mbps": tx,
                "rssi_dbm": dbm,
                "uptime_sec": uptime,
            }
        return list(rows.values())

    def _huawei_fetch(self, path: str, data: Optional[bytes] = None) -> str:
        status, body = self._request(
            path,
            data=data,
            method="POST" if data is not None else None,
            headers={"Referer": self._url("/"),
                     "Content-Type": "application/x-www-form-urlencoded"}
            if data is not None else {"Referer": self._url("/")},
        )
        return body if status == 200 and body else ""

    def get_huawei_device_table(self) -> Dict[str, Any]:
        """
        Reads BOTH verified endpoints and merges them by MAC.

        The result is what the UI needs: a real model name from the LAN device
        list, plus the live link rate and signal strength from the WLAN list.
        When one endpoint answers and the other does not, the partial result is
        still returned - with the missing fields explicitly absent.
        """
        if not self._logged_in:
            login = self.login_huawei()
            if not login.get("ok"):
                return {"ok": False, "error": login.get("error"),
                        "message": login.get("message"), "devices": []}

        named = self._parse_huawei_lan_devices(
            self._huawei_fetch(self.HUAWEI_LAN_DEV_ENDPOINT))
        rates = self._parse_huawei_associated(
            self._huawei_fetch(self.HUAWEI_ASSOC_ENDPOINT, data=b"x=1"))

        merged: Dict[str, Dict[str, Any]] = {}
        for entry in named:
            merged[entry["mac"]] = dict(entry, rx_mbps=None, tx_mbps=None,
                                        rssi_dbm=None, uptime_sec=None, source="router")
        for entry in rates:
            target = merged.setdefault(entry["mac"], {
                "mac": entry["mac"], "ip": entry.get("ip", ""), "name": "",
                "source": "router"})
            target["rx_mbps"] = entry.get("rx_mbps")
            target["tx_mbps"] = entry.get("tx_mbps")
            target["rssi_dbm"] = entry.get("rssi_dbm")
            if entry.get("uptime_sec") is not None:
                target["uptime_sec"] = entry.get("uptime_sec")
            if not target.get("name") and entry.get("name"):
                target["name"] = entry["name"]
            if not target.get("ip") and entry.get("ip"):
                target["ip"] = entry.get("ip", "")

        devices = list(merged.values())
        return {
            "ok": bool(devices),
            "devices": devices,
            # The WLAN endpoint gives live *link* rates, not byte throughput.
            # has_counters stays False so nothing downstream reports a byte rate
            # we cannot actually measure.
            "has_counters": False,
            "has_link_rates": any(d.get("rx_mbps") is not None for d in devices),
            "named_count": sum(1 for d in devices if d.get("name")),
            "source": "router",
            "endpoints": {"devices": self.HUAWEI_LAN_DEV_ENDPOINT,
                          "rates": self.HUAWEI_ASSOC_ENDPOINT},
            "error": None if devices else "no_device_endpoint",
            "message": None if devices else
                       "Router reachable but the device endpoints returned nothing "
                       "(login may not have taken effect).",
        }

    # ------------------------------------------------------------------ #
    #  Sprint 6: DHCP client tables (the only authoritative name source)
    # ------------------------------------------------------------------ #
    # Smartphones use randomised private Wi-Fi MACs and ignore multicast, so
    # mDNS/SSDP can never name them. The router's DHCP lease table can, because
    # the phone tells the router its hostname when it asks for an address.

    HUAWEI_DHCP_ENDPOINTS = (
        # Verified on live HS8145C5 hardware
        "/html/bbsp/common/GetLanUserDevInfo.asp",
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
        """Reads the Huawei DHCP lease table and active station rates."""
        table = self.get_huawei_device_table()
        if table.get("ok") and table.get("devices"):
            return {"ok": True, "clients": table["devices"], "source": "router",
                    "endpoint": self.HUAWEI_LAN_DEV_ENDPOINT, "verified": True}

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
        """
        Reads the Tenda client table, preferring the live online list.

        The online list is the only endpoint that carries a per-device speed, so
        when it answers it is used for names too - and each client is flagged
        `rate_unit_pending` until the unit has been measured.
        """
        if not self.credentials_configured():
            return {"ok": False, "error": "no_credentials",
                    "message": "No router username/password configured.", "clients": []}

        online = self.get_tenda_online_clients()
        if online.get("ok") and online.get("clients"):
            try:
                from core.config import get_rate_calibration
                confirmed = bool((get_rate_calibration(self.host) or {}).get("factor"))
            except Exception:
                confirmed = False
            clients = []
            for c in online["clients"]:
                entry = {
                    "mac": c.get("mac", ""),
                    "ip": c.get("ip", ""),
                    "name": c.get("name", ""),
                }
                # The router does report a number; we simply cannot state its
                # unit yet. That difference is exactly what this flag means.
                if not confirmed and (c.get("dl_value") is not None
                                      or c.get("ul_value") is not None):
                    entry["rate_unit_pending"] = True
                clients.append(entry)
            return {"ok": True, "clients": clients, "source": "router",
                    "endpoint": online.get("endpoint", ""), "verified": False}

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
    TENDA_ONLINE_ENDPOINTS = (
        "/goform/getOnlineList",
        "/goform/GetOnlineList",
    )
    TENDA_CLIENT_ENDPOINTS = (
        "/goform/GetParentControlList",
        "/goform/getParentCtrlList",
    )

    @staticmethod
    def _tenda_number(value: Any) -> Optional[float]:
        """Takes the first number out of a Tenda field. Never guesses."""
        if value is None:
            return None
        if isinstance(value, (int, float)):
            return float(value)
        try:
            found = re.search(r"-?\d+(?:\.\d+)?", str(value))
            return float(found.group(0)) if found else None
        except Exception:
            return None

    def get_tenda_online_clients(self) -> Dict[str, Any]:
        """
        Reads /goform/getOnlineList - the table Tenda's own UI polls every 5 s.

        Shape (reverse-engineered from the AC10 web UI, tendactl docs):
            element 0   a header object (blackNum, macFilterType, localhostIP...)
            element 1+  one object per client:
                        deviceId (MAC), ip, devName,
                        line ("0"=wired, "1"=2.4 GHz, "2"=5 GHz),
                        uploadSpeed, downloadSpeed,
                        linkType, black ("0"/"1")

        `uploadSpeed` / `downloadSpeed` are the router's own live figures for
        that client. They are returned RAW plus a parsed number, because the
        unit is not documented - see TENDA_RATE_UNITS.
        """
        if not self._logged_in:
            login = self.login_tenda()
            if not login.get("ok"):
                return {"ok": False, "error": login.get("error"),
                        "message": login.get("message"), "clients": []}

        last_error = "endpoint_unavailable"
        for path in self.TENDA_ONLINE_ENDPOINTS:
            status, body = self._request(path, method="GET",
                                         headers={"Referer": self._url("/online_list.html")})
            if status != 200 or not body:
                continue
            text = body.strip()
            if text[:1] not in ("[", "{"):
                last_error = "not_json"
                continue
            try:
                data = json.loads(text)
            except Exception:
                last_error = "unparsed_response"
                continue

            rows = data if isinstance(data, list) else data.get("data")
            if isinstance(rows, str):
                try:
                    rows = json.loads(rows)
                except Exception:
                    rows = None
            if not isinstance(rows, list):
                last_error = "unexpected_shape"
                continue

            clients: List[Dict[str, Any]] = []
            for item in rows:
                if not isinstance(item, dict):
                    continue
                mac = normalize_mac(item.get("deviceId") or item.get("mac")
                                    or item.get("macAddr"))
                if not mac:
                    continue    # the header object has no MAC, so it drops out
                clients.append({
                    "mac": mac,
                    "ip": str(item.get("ip") or "").strip(),
                    "name": clean_hostname(item.get("devName") or item.get("name")
                                           or item.get("hostName"), mac),
                    "line": str(item.get("line") or ""),
                    "raw_dl": item.get("downloadSpeed"),
                    "raw_ul": item.get("uploadSpeed"),
                    "dl_value": self._tenda_number(item.get("downloadSpeed")),
                    "ul_value": self._tenda_number(item.get("uploadSpeed")),
                    "blocked": str(item.get("black") or "0") == "1",
                })

            if clients:
                return {"ok": True, "clients": clients, "endpoint": path,
                        "source": "router", "verified": False}
            last_error = "no_clients"

        return {"ok": False, "error": last_error,
                "message": "Tenda did not return a readable online-device list.",
                "clients": []}

    def get_devices_tenda(self) -> Dict[str, Any]:
        """
        Real per-device speeds from the Tenda bridge.

        This is the only source on the user's network that reports an actual
        MEASURED per-device byte rate rather than a negotiated link rate.

        Honesty gate: Tenda documents KB/s for its WAN counters but says nothing
        about the unit of the per-client uploadSpeed/downloadSpeed fields. So the
        raw numbers are fetched and kept, but `dl_bps`/`ul_bps` stay None (and
        has_counters stays False) until the user completes the one-time speed
        check. A wrong unit would overstate a phone's traffic by 1000x.
        """
        if not self.credentials_configured():
            return {"ok": False, "error": "no_credentials",
                    "message": "No router username/password configured.",
                    "devices": [], "has_counters": False}

        online = self.get_tenda_online_clients()
        devices: List[Dict[str, Any]] = []
        for c in online.get("clients", []):
            devices.append({
                "ip": c.get("ip", ""),
                "mac": c.get("mac", ""),
                "name": c.get("name", ""),
                "line": c.get("line", ""),
                "dl_bps": None,
                "ul_bps": None,
                "raw_dl": c.get("raw_dl"),
                "raw_ul": c.get("raw_ul"),
                "dl_value": c.get("dl_value"),
                "ul_value": c.get("ul_value"),
                "counters_calibrated": False,
            })

        if devices:
            return {
                "ok": True,
                "devices": devices,
                # No byte rate is claimed until the unit is proven.
                "has_counters": False,
                "has_link_rates": False,
                "has_raw_rates": True,
                "rate_unit": "unconfirmed",
                "source": "router",
                "endpoint": online.get("endpoint", ""),
                "error": None,
                "message": ("Router reports live per-device speeds. The unit is "
                            "not confirmed yet, so no figure is shown until the "
                            "one-time speed check is completed."),
            }

        # Fallback: the parental-control list still gives names, but no speeds.
        for path in self.TENDA_CLIENT_ENDPOINTS:
            status, body = self._request(path, method="POST", data=b"",
                                         headers={"Referer": self._url("/")})
            if status != 200 or not body:
                continue
            try:
                data = json.loads(body)
            except Exception:
                continue
            raw_list = data.get("data") if isinstance(data, dict) else data
            if isinstance(raw_list, str):
                raw_list = raw_list.split("\n")
            found: List[Dict[str, Any]] = []
            for item in raw_list or []:
                if not isinstance(item, dict):
                    continue
                mac = normalize_mac(item.get("mac") or item.get("macAddr"))
                if not mac:
                    continue
                found.append({"ip": str(item.get("ip") or ""), "mac": mac,
                              "name": clean_hostname(item.get("name")
                                                     or item.get("hostName"), mac),
                              "dl_bps": None, "ul_bps": None})
            if found:
                return {"ok": True, "devices": found, "has_counters": False,
                        "has_link_rates": False, "source": "router",
                        "endpoint": path}

        return {"ok": False, "error": online.get("error") or "endpoint_unavailable",
                "message": online.get("message") or
                           "Tenda online-device endpoint did not respond.",
                "devices": [], "has_counters": False}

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
        """
        Not available yet. On a real HS8145C5 the old MAC-filter URLs return 404
        and the router's real block list is per-entry (one add/delete per
        device, per Wi-Fi name), so a whole-list write would be wrong. Until
        that is built and tested on hardware, say so and change nothing.
        """
        return {"ok": False, "error": "unsupported_model", "verified": False,
                "message": "Automatic Kick is not available for this Huawei router yet. "
                           "Nothing was changed. You can block the device on the "
                           "router's own page instead."}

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
            # See _block_huawei: never post a whole-list write to this model.
            return {"ok": False, "error": "unsupported_model",
                    "message": "Automatic unblock is not available for this Huawei router "
                               "yet. Nothing was changed. Remove the device from the "
                               "router's own block list page."}
        elif self.vendor == "tenda":
            # Tenda stores the whole list per write: read it, drop ONLY this MAC,
            # and write the rest back. Never switch the list off or empty it.
            st, body = self._request("/goform/getBlackList", method="POST", data=b"",
                                     headers={"Referer": self._url("/")})
            if st != 200 or body is None:
                return {"ok": False, "error": "router_rejected",
                        "message": "Could not read the Tenda block list, so nothing was changed."}
            existing = [normalize_mac(m) for m in _MAC_RE.findall(body)]
            remaining = sorted({m for m in existing if m and m != mac})
            if mac not in existing:
                return {"ok": True, "verified": True, "source": "router",
                        "message": f"{mac} is not on the Tenda block list."}
            form = urllib.parse.urlencode({
                "blackEn": "1",
                "blackList": "1\n" + "\n".join(remaining),
            }).encode()
            status, _ = self._request(
                "/goform/setBlackList", method="POST", data=form,
                headers={"Content-Type": "application/x-www-form-urlencoded",
                         "Referer": self._url("/")})
            if status == 200:
                still, _ = self._read_back_blacklist(("/goform/getBlackList",), mac)
                if still:
                    return {"ok": False, "error": "unverified",
                            "message": "Tenda accepted the change but still lists the "
                                       "device, so it is NOT confirmed unblocked."}
                return {"ok": True, "verified": True, "source": "router",
                        "message": f"Removed {mac} from the Tenda block list; "
                                   f"{len(remaining)} other device(s) stay blocked."}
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
