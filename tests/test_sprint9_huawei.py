"""Sprint 9: Huawei HS8145C5 integration, verified against the probed endpoints.

The parsers are exercised on payloads shaped exactly like the live firmware:

  GET  /asp/GetRandCount.asp                              -> session token
  POST /login.cgi  (UserName, PassWord=base64, x.X_HW_Token)
  GET  /html/bbsp/common/GetLanUserDevInfo.asp            -> new USERDevice(...)
  POST /html/amp/wlaninfo/getassociateddeviceinfo.asp     -> new stAssociatedDevice(...)

No network access is used: a mock client overrides _request.
"""
import sys, os, base64, urllib.parse, re
if hasattr(sys.stdout, "reconfigure"):  # emoji output must not crash a cp1252 console
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ok = True
def t(cond, msg, extra=""):
    global ok
    print(("PASS" if cond else "FAIL") + " - " + msg + (f"   {extra}" if extra else ""))
    ok = ok and cond

from core.router_client import (RouterClient, ADAPTER_STATUS, decode_huawei_escapes,
                                normalize_mac)
from core.device_discovery import merge_router_names

# Realistic firmware payloads -------------------------------------------------
LAN_BODY = r'''
<html><script>
var UserDevInfo = new Array();
UserDevInfo[0] = new USERDevice('Wireless Terminal-realme\x2dGT6','192.168.100.23','1a:2b:3c:4d:5e:6f','1','0');
UserDevInfo[1] = new USERDevice('Wireless Terminal-POCO\x2dC85','192.168.100.31','de:ad:be:ef:00:11','1','0');
UserDevInfo[2] = new USERDevice('MirzaJunaid','192.168.100.14','aa:bb:cc:11:22:33','1','0');
UserDevInfo[3] = new USERDevice('Wireless Terminal-TECNO\x2dSPARK\x2dGo\x2d1','192.168.100.44','11:22:33:44:55:66','1','0');
UserDevInfo[4] = new USERDevice('Wireless Terminal-BH805G','192.168.100.52','22:33:44:55:66:77','1','0');
</script></html>
'''

ASSOC_BODY = r'''
<html><script>
if(x=1){var stDev = new Array();
stDev[0]=new stAssociatedDevice('1','192.168.100.23','1a:2b:3c:4d:5e:6f',866.7,6.0,172800,-52);
stDev[1]=new stAssociatedDevice('2','192.168.100.31','de:ad:be:ef:00:11',144.0,72.2,86400,-67);
stDev[2]=new stAssociatedDevice('3','192.168.100.14','aa:bb:cc:11:22:33',288.0,144.0,3600,-44);
stDev[3]=new stAssociatedDevice('4','192.168.100.44','11:22:33:44:55:66',72.2,72.2,600,-78);
}
</script></html>
'''

class MockHS8145C5(RouterClient):
    """Serves the exact endpoints probed on the live ONT."""

    def __init__(self, password="Secret123", reject=False, empty_assoc=False):
        super().__init__("192.168.100.1", username="admin", password=password,
                         vendor="huawei")
        self.reject = reject
        self.empty_assoc = empty_assoc
        self.calls = []

    def _request(self, path, data=None, headers=None, method=None):
        self.calls.append((path, method, data, headers))
        if path == "/asp/GetRandCount.asp" and data is None:
            return 200, "a1b2c3d4"
        if path == "/login.cgi" and data is not None:
            form = urllib.parse.parse_qs(data.decode())
            got_pw = form.get("PassWord", [""])[0]
            want = base64.b64encode(self.password.encode()).decode()
            token_ok = form.get("x.X_HW_Token", [""])[0] == "a1b2c3d4"
            if self.reject or got_pw != want or not token_ok:
                return 200, "<html>Wrong password. Please try again.</html>"
            self._logged_in = True
            return 200, "<html><Frame src='index.asp'></html>"
        if path == "/html/bbsp/common/GetLanUserDevInfo.asp":
            if not self._logged_in:
                return 200, "<html>login.asp</html>"
            return 200, LAN_BODY
        if path == "/html/amp/wlaninfo/getassociateddeviceinfo.asp":
            if not self._logged_in:
                return 200, "<html>login.asp</html>"
            t_ok = (data == b"x=1")
            self.calls[-1] = (path, "POST" if t_ok else "BAD-PAYLOAD", data, headers)
            return 200, ("" if self.empty_assoc else ASSOC_BODY)
        return 404, ""

# =====================================================================
print("=== 1. ESCAPE DECODING (\\x2d etc.) ===\n")
t(decode_huawei_escapes(r"realme\x2dGT6") == "realme-GT6", "\\x2d decodes to a hyphen")
t(decode_huawei_escapes(r"a\x2eb") == "a.b", "\\x2e decodes to a dot")
t(decode_huawei_escapes(r"a\x3ab") == "a:b", "\\x3a decodes to a colon")
t(decode_huawei_escapes(r"TECNO\x2dSPARK\x2dGo\x2d1") == "TECNO-SPARK-Go-1",
  "multi-escape model name fully decoded")
t(decode_huawei_escapes("") == "" and decode_huawei_escapes(None) == "", "empty/None safe")
t(decode_huawei_escapes(r"bad\xZZ") == r"bad\xZZ", "malformed escape left intact, no crash")

# =====================================================================
print("\n=== 2. AUTHORITATIVE HOSTNAMES (GetLanUserDevInfo) ===\n")
devs = RouterClient._parse_huawei_lan_devices(LAN_BODY)
by_mac = {d["mac"]: d for d in devs}
t(len(devs) == 5, "all five devices parsed", len(devs))
for mac, want in [("1a:2b:3c:4d:5e:6f", "realme-GT6"),
                  ("de:ad:be:ef:00:11", "POCO-C85"),
                  ("aa:bb:cc:11:22:33", "MirzaJunaid"),
                  ("11:22:33:44:55:66", "TECNO-SPARK-Go-1"),
                  ("22:33:44:55:66:77", "BH805G")]:
    t(by_mac.get(mac, {}).get("name") == want, f"{want} extracted", by_mac.get(mac, {}).get("name"))
t(by_mac["1a:2b:3c:4d:5e:6f"]["ip"] == "192.168.100.23", "IP extracted")
t(all("\\x" not in d["name"] for d in devs), "no raw escape sequences leak into names")
t("Wireless Terminal-" not in str(devs), "firmware prefix stripped from models")
t(RouterClient._parse_huawei_lan_devices("") == [], "empty body safe")
t(RouterClient._parse_huawei_lan_devices("<html>nothing</html>") == [],
  "unrelated HTML yields nothing")

# =====================================================================
print("\n=== 3. LIVE LINK RATES + RSSI (getassociateddeviceinfo) ===\n")
rows = RouterClient._parse_huawei_associated(ASSOC_BODY)
rates = {r["mac"]: r for r in rows}
t(len(rows) == 4, "four associated clients parsed", len(rows))

r = rates.get("1a:2b:3c:4d:5e:6f", {})
t(r.get("rx_mbps") == 866.7, "rx rate is 866.7 Mbps, not the row id", r.get("rx_mbps"))
t(r.get("tx_mbps") == 6.0, "tx rate is 6.0 Mbps", r.get("tx_mbps"))
t(r.get("rssi_dbm") == -52.0, "RSSI parsed as a negative dBm", r.get("rssi_dbm"))
t(r.get("ip") == "192.168.100.23", "IP attached")

r2 = rates.get("de:ad:be:ef:00:11", {})
t(r2.get("rx_mbps") == 144.0 and r2.get("tx_mbps") == 72.2, "second client rates correct")
t(r2.get("rssi_dbm") == -67.0, "second client RSSI correct")
t(rates.get("11:22:33:44:55:66", {}).get("rssi_dbm") == -78.0, "weak-signal client RSSI kept")

# The row id must never be mistaken for a rate (a real bug found in development)
t(r.get("rx_mbps") != 1.0, "the sequential row id is NOT reported as 1 Mbps")

# missing fields stay None rather than becoming zero
sparse = "new stAssociatedDevice('9','192.168.100.9','aa:aa:aa:aa:aa:aa');"
s_rows = RouterClient._parse_huawei_associated(sparse)
t(len(s_rows) == 1, "row with no numbers still parsed")
t(s_rows[0]["rx_mbps"] is None and s_rows[0]["rssi_dbm"] is None,
  "absent rate/signal are None, never 0")

# =====================================================================
print("\n=== 4. LOGIN (POST /login.cgi, base64 password) ===\n")
good = MockHS8145C5()
res = good.login_huawei()
t(res["ok"], "login succeeds with the verified payload", res.get("error"))
t(res.get("variant") == "login_cgi_base64", "the base64 /login.cgi variant is used",
  res.get("variant"))

login_call = [c for c in good.calls if c[0] == "/login.cgi"][0]
form = urllib.parse.parse_qs(login_call[2].decode())
t(form.get("UserName", [""])[0] == "admin", "UserName sent")
t(form.get("PassWord", [""])[0] == base64.b64encode(b"Secret123").decode(),
  "password is plain base64, as the firmware expects")
t(form.get("x.X_HW_Token", [""])[0] == "a1b2c3d4", "token echoed back")
t("body:Language:english:id=-1" in login_call[3].get("Cookie", ""), "cookie header sent")
t(login_call[3].get("Referer") == "http://192.168.100.1/", "Referer header sent")

bad = MockHS8145C5(reject=True)
t(bad.login_huawei()["ok"] is False, "wrong password is reported as failure")
t(not bad._logged_in, "failed login does not mark the session as logged in")

t(RouterClient("192.168.100.1", username="", password="").login_huawei()["error"]
  == "no_credentials", "no credentials refused before any request")

# =====================================================================
print("\n=== 5. MERGED DEVICE TABLE ===\n")
c = MockHS8145C5()
table = c.get_huawei_device_table()
t(table["ok"], "device table read", table.get("error"))
t(len(table["devices"]) >= 5, "all named devices present", len(table["devices"]))
merged = {d["mac"]: d for d in table["devices"]}

m = merged["1a:2b:3c:4d:5e:6f"]
t(m["name"] == "realme-GT6", "model name merged by MAC", m["name"])
t(m["rx_mbps"] == 866.7, "link rate merged onto the same MAC", m["rx_mbps"])
t(m["rssi_dbm"] == -52.0, "signal merged onto the same MAC")

t(table["has_counters"] is False,
  "byte counters reported unavailable (the ONT exposes link rates, not bytes)")
t(table["has_link_rates"] is True, "link rates flagged as available")
t(table["named_count"] == 5, "named_count reports real coverage", table["named_count"])

# a client seen by the WLAN endpoint but missing from the LAN list still appears
only_rates = MockHS8145C5()
only_rates._logged_in = True
partial = RouterClient._parse_huawei_associated(
    "new stAssociatedDevice('1','192.168.100.99','aa:bb:cc:dd:ee:ff',300.0,300.0,60,-50);")
t(len(partial) == 1, "rate-only client parsed independently")

# empty WLAN table must not invent rates
empty = MockHS8145C5(empty_assoc=True)
empty._logged_in = True
tbl = empty.get_huawei_device_table()
t(all(d.get("rx_mbps") is None for d in tbl["devices"]),
  "empty WLAN table -> no invented link rates")
t(tbl["has_link_rates"] is False, "and has_link_rates is False")

# =====================================================================
print("\n=== 6. MERGE INTO DEVICE RADAR ===\n")
identity = {"192.168.100.23": {"mac": "1a:2b:3c:4d:5e:6f", "sources": []}}
name_map = {"by_mac": {m["mac"]: m for m in table["devices"]}, "by_ip": {}}
out = merge_router_names(identity, name_map)
d = out["192.168.100.23"]
t(d["friendly_name"] == "realme-GT6", "router model wins when no protocol named it")
t(d["rx_mbps"] == 866.7 and d["rssi_dbm"] == -52.0, "link data carried to the UI")
t(d["link_source"] == "router_wlan", "link data tagged with its source")

# a live mDNS name still takes precedence over the router
with_mdns = {"192.168.100.23": {"friendly_name": "realme.local", "discovery": "mdns",
                                "sources": ["mdns"], "mac": "1a:2b:3c:4d:5e:6f"}}
d2 = merge_router_names(with_mdns, name_map)["192.168.100.23"]
t(d2["friendly_name"] == "realme.local", "mDNS name still wins")
t(d2["rx_mbps"] == 866.7, "but the link rate is still attached")

# =====================================================================
print("\n=== 7. HONEST LEDGER ===\n")
h = ADAPTER_STATUS["huawei"]
t(h["verified"] is True, "Huawei marked verified (probed on real hardware)")
t(h["per_device_link_rates"] is True, "link rates advertised")
t(h["per_device_signal"] is True, "signal advertised")
t(h["per_device_counters"] is False,
  "byte counters honestly reported as unavailable for this model")
t(ADAPTER_STATUS["tenda"]["verified"] is False, "Tenda remains unverified")

# =====================================================================
print("\n=== 8. ZERO DEPENDENCIES ===\n")
import ast
tree = ast.parse(open(os.path.join(ROOT, "core", "router_client.py"), encoding="utf-8").read())
mods = {n.names[0].name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import)}
mods |= {n.module.split(".")[0] for n in ast.walk(tree)
         if isinstance(n, ast.ImportFrom) and n.module}
t(mods <= {"re", "json", "base64", "hashlib", "urllib", "typing", "time",
           "threading", "core"}, "router_client.py is still stdlib-only",
  sorted(mods - {"re", "json", "base64", "hashlib", "urllib", "typing", "time",
                 "threading", "core"}))

print("\n" + ("ALL SPRINT-9 CHECKS PASSED" if ok else "SOME CHECKS FAILED"))
sys.exit(0 if ok else 1)
