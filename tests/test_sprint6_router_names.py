"""Sprint 6 verification: DHCP names, real AP kick with read-back, merge."""
import sys, os, time, threading
if hasattr(sys.stdout, "reconfigure"):  # emoji output must not crash a cp1252 console
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

ok = True
def t(cond, msg, extra=""):
    global ok
    print(("PASS" if cond else "FAIL") + " - " + msg + (f"   {extra}" if extra else ""))
    ok = ok and cond

from core.router_client import (RouterClient, normalize_mac, clean_hostname,
                                ADAPTER_STATUS, get_dhcp_name_map, _DHCP_CACHE)
from core.device_discovery import merge_router_names

# =====================================================================
print("=== 1. MAC NORMALISATION ===\n")
t(normalize_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff", "dash form normalised")
t(normalize_mac("1A2B3C4D5E6F") == "1a:2b:3c:4d:5e:6f", "compact form normalised")
t(normalize_mac("aa:bb:cc:dd:ee:ff") == "aa:bb:cc:dd:ee:ff", "colon form idempotent")
t(normalize_mac("") == "" and normalize_mac(None) == "", "empty/None safe")
t(normalize_mac("zz:zz") == "", "garbage rejected")

# =====================================================================
print("\n=== 2. HOSTNAME HYGIENE ===\n")
t(clean_hostname("realme-GT-6") == "realme-GT-6", "real hostname kept")
for junk, why in [("", "empty"), ("unnamed", "firmware placeholder"),
                  ("unknown", "placeholder"), ("*", "asterisk"),
                  ("SSID-1", "interface label"), ("LAN2", "interface label"),
                  ("1a:2b:3c:4d:5e:6f", "MAC echoed as name"),
                  ('var DhcpList = [ "P', "JS wrapper leak"),
                  ("<b>", "markup leak"), ("a/b", "path chars")]:
    t(clean_hostname(junk, "1a:2b:3c:4d:5e:6f") == "", f"rejected: {why}")
t(clean_hostname(' "Galaxy  S24" ') == "Galaxy-S24", "quotes stripped, spaces -> hyphen")

# =====================================================================
print("\n=== 3. DHCP TABLE PARSING (real firmware shapes) ===\n")
R = RouterClient

pipe = ("HostName|IPAddress|MACAddress|PortType\n"
        "realme-GT-6|192.168.100.23|1A-2B-3C-4D-5E-6F|SSID-1;\n"
        "DESKTOP-JQ7|192.168.100.14|AA:BB:CC:11:22:33|LAN;\n"
        "unnamed|192.168.100.51|DE-AD-BE-EF-00-11|SSID-1;")
got = {c["mac"]: c for c in R._parse_dhcp_table(pipe)}
t(got["1a:2b:3c:4d:5e:6f"]["name"] == "realme-GT-6", "pipe: phone hostname extracted")
t(got["1a:2b:3c:4d:5e:6f"]["ip"] == "192.168.100.23", "pipe: IP extracted")
t(got["aa:bb:cc:11:22:33"]["name"] == "DESKTOP-JQ7", "pipe: second host")
t(got["de:ad:be:ef:00:11"]["name"] == "", "pipe: junk hostname -> empty, not 'SSID-1'")
t(len(got) == 3, "pipe: all three leases kept", len(got))

html_doc = ("<table><tr><th>Host</th><th>IP</th><th>MAC</th></tr>"
            "<tr><td>Galaxy-S24</td><td>192.168.100.31</td><td>de:ad:be:ef:00:11</td></tr>"
            "<tr><td>Mi-Box</td><td>192.168.100.44</td><td>aa:bb:cc:99:88:77</td></tr></table>")
got = {c["mac"]: c["name"] for c in R._parse_dhcp_table(html_doc)}
t(got.get("de:ad:be:ef:00:11") == "Galaxy-S24", "HTML table parsed")
t(got.get("aa:bb:cc:99:88:77") == "Mi-Box", "HTML table: second row parsed")

js_arr = 'var L = [ "realme-GT-6,192.168.100.23,1a2b3c4d5e6f", "TV,192.168.100.40,AABBCC112233" ];'
got = {c["mac"]: c["name"] for c in R._parse_dhcp_table(js_arr)}
t(got.get("1a:2b:3c:4d:5e:6f") == "realme-GT-6", "JS array: names not cross-contaminated")
t(got.get("aa:bb:cc:11:22:33") == "TV", "JS array: second name correct")

json_doc = ('[{"mac":"1a:2b:3c:4d:5e:6f","ip":"192.168.100.23","name":"realme-GT-6"},'
            '{"mac":"de:ad:be:ef:00:11","ip":"192.168.100.31","name":"Galaxy-S24"}]')
got = {c["mac"]: c for c in R._parse_dhcp_table(json_doc)}
t(got["1a:2b:3c:4d:5e:6f"]["name"] == "realme-GT-6", "JSON array parsed")
t(got["1a:2b:3c:4d:5e:6f"]["ip"] == "192.168.100.23", "JSON: IP not lost")

wrapped = '{"data":[{"macAddr":"1A-2B-3C-4D-5E-6F","ipAddr":"192.168.0.9","hostName":"realme-GT-6"}]}'
got = R._parse_dhcp_table(wrapped)
t(len(got) == 1 and got[0]["name"] == "realme-GT-6", "Tenda wrapped JSON parsed")

t(R._parse_dhcp_table("") == [], "empty body safe")
t(R._parse_dhcp_table("no devices here") == [], "unrelated text yields nothing")
t(len(R._parse_dhcp_table("P1|192.168.1.2|1a:2b:3c:4d:5e:6f\nP1|192.168.1.2|1a:2b:3c:4d:5e:6f")) == 1,
  "duplicate leases collapse to one")

# =====================================================================
print("\n=== 4. REAL AP KICK (mock router with read-back) ===\n")

class MockRouter(RouterClient):
    """Simulates Huawei firmware. `honest=False` mimics a router that accepts a
    write but silently ignores it - the case we must never report as blocked."""
    def __init__(self, honest=True, **kw):
        # NOTE: `password` is a read-only property on RouterClient, so the
        # credential must go in via the constructor argument, never as an attr.
        super().__init__("192.168.100.1", username="admin",
                         password="routerpass", vendor="huawei")
        self.honest = honest
        self.blacklist = set()
        self.writes = []

    def _request(self, path, data=None, headers=None, method=None):
        if "GetRandCount" in path and data is None:
            return 200, "tok123"
        # Sprint 9 moved the login POST to /login.cgi (verified on real
        # hardware), so the fixture honours that endpoint. A successful login
        # is confirmed by a readable protected page, exactly as the product does.
        if path == "/login.cgi" or ("GetRandCount" in path and data is not None):
            self._logged_in = True
            return 200, "<html>Frame</html>"
        if path == "/html/bbsp/common/GetLanUserDevInfo.asp":
            return 200, ("new USERDevice('Phone','192.168.100.23',"
                         "'1a:2b:3c:4d:5e:6f')") if self._logged_in else (200, "")
        if "macfilter" in path and method == "POST":
            self.writes.append(data)
            if self.honest:
                # parse x.MacFilterList out of the form body
                import urllib.parse
                q = urllib.parse.parse_qs((data or b"").decode())
                for m in q.get("x.MacFilterList", []):
                    if m:
                        self.blacklist.add(normalize_mac(m))
            return 200, "ok"
        if "macfilter" in path:
            body = "".join(f"<td>{m}</td>" for m in sorted(self.blacklist))
            return 200, f"<table>{body}</table>"
        return 404, ""

# Phase 1: the Huawei MAC-filter URLs this mock used to fake return 404 on a
# real HS8145C5, so Huawei Kick now refuses honestly and writes nothing.
r = MockRouter(honest=True)
res = r.block_device("AA-BB-CC-DD-EE-FF")
t(res["ok"] is False and res["error"] == "unsupported_model",
  "Huawei Kick refuses honestly (not built on real endpoints yet)", res.get("error"))
t(len(r.writes) == 0 and not r.blacklist, "and sends no write to the router")


class TendaMock(RouterClient):
    """Tenda-style whole-list blacklist. honest=False accepts writes but ignores them."""
    def __init__(self, honest=True):
        super().__init__("192.168.0.1", username="admin", password="pw", vendor="tenda")
        self.honest, self.blacklist, self.writes = honest, set(), []

    def _request(self, path, data=None, headers=None, method=None):
        if path == "/goform/getBlackList":
            return 200, "\n".join(sorted(self.blacklist))
        if path == "/goform/setBlackList":
            self.writes.append(data)
            if self.honest:
                import urllib.parse
                q = urllib.parse.parse_qs((data or b"").decode())
                lines = q.get("blackList", [""])[0].split("\n")[1:]
                self.blacklist = {normalize_mac(m) for m in lines if m}
            return 200, "ok"
        return 404, ""


r = TendaMock(honest=True)
res = r.block_device("AA-BB-CC-DD-EE-FF")
t(res["ok"] is True, "honest router -> block reported ok")
t(res["verified"] is True, "honest router -> verified by read-back", res.get("error"))
t("aa:bb:cc:dd:ee:ff" in r.blacklist, "MAC actually in the router blacklist")
t(len(r.writes) == 1, "exactly one write issued")

# -- dishonest router: write accepted, silently ignored --
r2 = TendaMock(honest=False)
res2 = r2.block_device("aa:bb:cc:dd:ee:ff")
t(res2["ok"] is False, "ignored write is NOT reported as blocked")
t(res2["error"] == "unverified", "reported as 'unverified'", res2.get("error"))
t("NOT confirmed" in res2["message"], "message tells the user it is unconfirmed")

# -- refuses without credentials --
r3 = RouterClient("192.168.100.1", username="", password="")
t(r3.block_device("aa:bb:cc:dd:ee:ff")["error"] == "no_credentials", "no credentials refused")
# -- refuses a bad MAC --
t(MockRouter().block_device("garbage")["error"] == "no_mac", "invalid MAC refused")
# -- refuses unknown vendor --
r4 = RouterClient("192.168.100.1", username="a", password="b", vendor="mystery")
t(r4.block_device("aa:bb:cc:dd:ee:ff")["error"] == "unsupported_vendor", "unknown vendor refused")
# -- unblock (Tenda: removes only this MAC) --
r5 = TendaMock(); r5.blacklist = {"aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"}
un = r5.unblock_device("aa:bb:cc:dd:ee:ff")
t(un["ok"] is True and r5.blacklist == {"11:22:33:44:55:66"},
  "unblock removes only that device", un.get("error"))
un_hw = MockRouter().unblock_device("aa:bb:cc:dd:ee:ff")
t(un_hw["ok"] is False and un_hw["error"] == "unsupported_model",
  "Huawei unblock refuses honestly instead of wiping the list")

# =====================================================================
print("\n=== 5. DHCP NAME CACHE (never blocks the UI) ===\n")
_DHCP_CACHE["fetched_at"] = 0.0
snap = get_dhcp_name_map("192.168.100.1")
t(snap["state"] in ("idle", "fetching", "ok", "error"), "cache returns a valid state", snap["state"])
t(isinstance(snap["by_mac"], dict), "cache returns a dict even when empty")
t(get_dhcp_name_map("")["by_mac"] == {}, "no gateway -> empty map, no thread")
time.sleep(0.4)
snap2 = get_dhcp_name_map("192.168.100.1")
t(snap2["state"] in ("idle", "error"), "background fetch settles to a real outcome", snap2["state"])
t(snap2["error"] != "", "failure reason reported honestly", snap2.get("error"))

# =====================================================================
print("\n=== 6. MERGE INTO DEVICE NAMES ===\n")
identity = {
    "192.168.100.14": {"friendly_name": "desktop-jq7.local", "discovery": "mdns",
                       "sources": ["mdns"], "mac": "aa:bb:cc:11:22:33"},
    "192.168.100.23": {"mac": "1a:2b:3c:4d:5e:6f", "sources": []},
}
name_map = {"by_mac": {
    "aa:bb:cc:11:22:33": {"mac": "aa:bb:cc:11:22:33", "ip": "192.168.100.14", "name": "DESKTOP-JQ7"},
    "1a:2b:3c:4d:5e:6f": {"mac": "1a:2b:3c:4d:5e:6f", "ip": "192.168.100.23", "name": "realme-GT-6"},
}, "by_ip": {}}
m = merge_router_names(identity, name_map)
t(m["192.168.100.14"]["friendly_name"] == "desktop-jq7.local", "live mDNS name NOT overwritten")
t(m["192.168.100.23"]["friendly_name"] == "realme-GT-6", "phone named from DHCP")
t(m["192.168.100.23"]["discovery"] == "router_dhcp", "source tagged as router_dhcp")
t("router_dhcp" in m["192.168.100.23"]["sources"], "source recorded in sources list")
t(merge_router_names(identity, {}) == identity, "empty map leaves identity untouched")
t(merge_router_names({}, name_map) != {}, "works with no prior discovery at all")

# a lease the ARP table never saw still surfaces
only_lease = {"by_mac": {}, "by_ip": {"192.168.100.99": {"mac": "dd:ee:ad:be:ef:00",
                                                          "ip": "192.168.100.99", "name": "iPad-Air"}}}
m2 = merge_router_names({}, only_lease)
t("192.168.100.99" in m2 and m2["192.168.100.99"]["friendly_name"] == "iPad-Air",
  "DHCP-only lease surfaced so the device is not missed")

# =====================================================================
print("\n=== 7. HONESTY LEDGER ===\n")
for v in ("huawei", "tenda"):
    t(ADAPTER_STATUS[v]["dhcp_names"] is True, f"{v} advertises DHCP naming")
# Sprint 9 probed Huawei on a real HS8145C5, so it is now legitimately verified.
# Tenda and UPnP remain unverified until they are tested on real hardware.
t(ADAPTER_STATUS["huawei"]["verified"] is True,
  "huawei is verified (probed on real HS8145C5 hardware in Sprint 9)")
for v in ("tenda", "upnp_igd"):
    t(ADAPTER_STATUS[v]["verified"] is False,
      f"{v} still marked unverified (no real-hardware test yet)")

# =====================================================================
print("\n=== 8. ZERO DEPENDENCIES ===\n")
import subprocess, ast as _ast
src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "core", "router_client.py")).read()
mods = {n.names[0].name.split(".")[0] for n in _ast.walk(_ast.parse(src))
        if isinstance(n, _ast.Import)}
mods |= {n.module.split(".")[0] for n in _ast.walk(_ast.parse(src))
         if isinstance(n, _ast.ImportFrom) and n.module}
stdlib = {"re", "json", "base64", "hashlib", "urllib", "typing", "time", "threading", "core"}
t(mods <= stdlib, "router_client.py uses only stdlib + core", sorted(mods - stdlib))

print("\n" + ("ALL SPRINT-6 CHECKS PASSED" if ok else "SOME CHECKS FAILED"))
sys.exit(0 if ok else 1)
