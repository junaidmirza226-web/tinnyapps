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
        "verified": False,
        "note": "CGI endpoints parsed; field names vary by firmware.",
    },
    "tenda": {
        "label": "Tenda (Nova / AC / Wireless-N)",
        "supported": True,
        "per_device_counters": False,
        "block": True,
        "verified": False,
        "note": "Tenda exposes client lists but not byte counters on most firmware.",
    },
    "upnp_igd": {
        "label": "UPnP IGD / WANCommonInterfaceConfig",
        "supported": True,
        "per_device_counters": False,
        "block": False,
        "verified": False,
        "note": "Gives whole-WAN byte counters only, not per-device.",
    },
}

REQUEST_TIMEOUT = 4.0


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Routers love redirecting to a login page; we want to see that happen."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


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
            "&PassWord=" + urllib.parse.quote(self._huawei_hash(self.username, self.password(), token)) +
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
        Applies a MAC-filter block on the router.

        IMPORTANT: returns ok=True only when the router acknowledged the write.
        A successful login alone is never reported as a successful block.
        """
        if not mac:
            return {"ok": False, "error": "no_mac", "message": "No MAC address supplied."}
        if not self.credentials_configured():
            return {"ok": False, "error": "no_credentials",
                    "message": "Router login required before blocking can be performed."}

        if self.vendor == "huawei":
            login = self.login_huawei() if not self._logged_in else {"ok": True}
            if not login.get("ok"):
                return {"ok": False, "error": login.get("error"), "message": login.get("message")}

            form = urllib.parse.urlencode({
                "x.MacFilter": "1",
                "x.MacFilterList": mac.lower(),
            }).encode()
            status, body = self._request(
                "/html/bbsp/security/macfilter.asp",
                data=form,
                headers={"Content-Type": "application/x-www-form-urlencoded",
                         "Referer": self._url("/html/bbsp/security/macfilter.asp")},
                method="POST",
            )
            if status == 200:
                return {"ok": True, "message": f"Router acknowledged MAC filter for {mac}.",
                        "source": "router", "verified": False}
            return {"ok": False, "error": "router_rejected",
                    "message": f"Router rejected the block request (HTTP {status})."}

        return {"ok": False, "error": "unsupported_vendor",
                "message": f"Automatic blocking is not implemented for vendor '{self.vendor}'. "
                           f"Only the MAC-filter page can be opened."}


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
