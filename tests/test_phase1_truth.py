"""Phase 1 verification: real per-app network use, and removal of features that
did not do what they claimed (Pause, PC-only block, dev-folder updater, speed
boost). Runs without admin; the live ETW check is in verify_all / manual test.
"""
import ast
import ctypes
import os
import struct
import sys
if hasattr(sys.stdout, "reconfigure"):  # emoji output must not crash a cp1252 console
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

ok = True


def t(cond, msg, extra=""):
    global ok
    print(("PASS" if cond else "FAIL") + " - " + msg + (f"   {extra}" if extra else ""))
    ok = ok and cond


from core import app_traffic as at  # noqa: E402

# ===================================================================
print("=== ETW STRUCTURES MATCH WINDOWS (x64) ===\n")
sizes = {"WNODE_HEADER": 48, "EVENT_TRACE_PROPERTIES": 120, "EVENT_HEADER": 80,
         "EVENT_RECORD": 112, "EVENT_TRACE": 88, "TRACE_LOGFILE_HEADER": 280,
         "EVENT_TRACE_LOGFILEW": 448}
if ctypes.sizeof(ctypes.c_void_p) == 8:
    for name, want in sizes.items():
        got = ctypes.sizeof(getattr(at, name))
        t(got == want, f"{name} is {want} bytes", got)

# ===================================================================
print("\n=== EVENT PARSING ===\n")


def v4(pid, size, daddr, saddr):
    return struct.pack("<II", pid, size) + bytes(daddr) + bytes(saddr) + b"\x00" * 16


def v6(pid, size, daddr, saddr):
    return struct.pack("<II", pid, size) + daddr + saddr + b"\x00" * 16


pub = [142, 250, 1, 1]
lan = [192, 168, 100, 5]
t(at.parse_network_event(11, v4(1234, 1500, lan, pub)) == (1234, "down", 1500),
  "TCPv4 receive counts as download")
t(at.parse_network_event(10, v4(1234, 600, pub, lan)) == (1234, "up", 600),
  "TCPv4 send counts as upload")
t(at.parse_network_event(43, v4(9, 100, lan, pub)) == (9, "down", 100), "UDPv4 receive counted")
t(at.parse_network_event(11, v4(1, 999, [127, 0, 0, 1], [127, 0, 0, 1])) is None,
  "loopback (inside this PC) is never counted")
g6 = bytes([0x20, 0x01] + [0] * 14)
loop6 = b"\x00" * 15 + b"\x01"
t(at.parse_network_event(27, v6(7, 2000, g6, g6)) == (7, "down", 2000), "TCPv6 receive counted")
t(at.parse_network_event(58, v6(7, 50, g6, g6)) == (7, "up", 50), "UDPv6 send counted")
t(at.parse_network_event(27, v6(7, 2000, loop6, g6)) is None, "IPv6 loopback skipped")
t(at.parse_network_event(14, v4(1, 1500, lan, pub)) is None,
  "retransmits are not double-counted")
t(at.parse_network_event(18, v4(1, 1500, lan, pub)) is None,
  "'copied on behalf of user' is not double-counted")
t(at.parse_network_event(11, b"\x00" * 6) is None, "truncated payload ignored safely")

# ===================================================================
print("\n=== NO ADMIN -> HONEST STATE, NO NUMBERS ===\n")
m = at.AppTrafficMeter()
if not at.is_admin():
    st = m.start()
    t(st["state"] == "needs_admin", "without admin the meter says so", st)
    t(m.top_apps() == [], "and reports no app speeds at all")
else:
    print("  (running as admin - skipped)")

# ===================================================================
print("\n=== READABLE LIST: NO JUMPING ===\n")
import time as _time  # noqa: E402
sm = at.AppTrafficMeter()
sm._state = "running"
sm._names = {1: "Steady.exe", 2: "Spiky.exe"}
sm._totals = {1: [0, 0], 2: [0, 0]}
sm._prev = {1: [0, 0], 2: [0, 0]}


def tick(steady, spiky):
    sm._totals[1][0] += steady
    sm._totals[2][0] += spiky
    sm._prev_time = _time.perf_counter() - 1.0
    return [r["name"] for r in sm.top_apps(min_interval=0)]


for _ in range(6):
    order = tick(500_000, 100_000)
t(order[0] == "Steady.exe", "steady app ranks first", order)
order = tick(500_000, 900_000)          # one-second spike from the other app
t(order[0] == "Steady.exe", "a single 1-second spike does not reshuffle the list", order)
order = tick(500_000, 0)                # spiky app goes quiet for a second
t("Spiky.exe" in order, "a 1-second pause does not make a row vanish", order)

# ===================================================================
print("\n=== OPTIMIZE: ONLY REAL, UNDOABLE CHANGES ===\n")
from core import optimizer as opt  # noqa: E402
measured = {"Cloudflare": 143.3, "Google": 61.5, "Quad9": 52.6,
            "AdGuard (blocks ads)": 205.8, "Control D (blocks ads)": 203.3}
t(opt.choose_dns(60.6, measured, False) == (None, False),
  "keeps current DNS when nothing is clearly faster (52.6 vs 60.6 ms)")
t(opt.choose_dns(120.0, measured, False) == ("Quad9", False),
  "switches to the fastest when it is clearly faster")
t(opt.choose_dns(60.6, measured, True) == (None, True),
  "skips ad blocking when it would make lookups 3x slower")
fast_ads = dict(measured, **{"AdGuard (blocks ads)": 70.0})
t(opt.choose_dns(60.6, fast_ads, True) == ("AdGuard (blocks ads)", False),
  "uses ad blocking when it costs little")
qid, pkt = opt._dns_query_packet("google.com")
t(pkt[12:24] == b"\x06google\x03com\x00" and pkt[-4:] == b"\x00\x01\x00\x01",
  "DNS lookup packet is well formed")
src_opt = open(os.path.join(ROOT, "core", "optimizer.py"), encoding="utf-8").read()
t("autotuninglevel" not in src_opt and "ResetServerAddresses" in src_opt,
  "no placebo tweaks; Undo restores automatic DNS")

# ===================================================================
print("\n=== STOP APP SAFETY ===\n")
from core.process_monitor import ProcessMonitor, is_protected  # noqa: E402
for name in ("svchost.exe", "lsass.exe", "csrss.exe", "explorer.exe", "MsMpEng.exe",
             "System", "NetGuardian.exe"):
    t(is_protected(name), f"{name} can never be closed")
t(not is_protected("chrome.exe"), "a normal app can be closed")
r = ProcessMonitor.terminate_app("svchost.exe")
t(r["success"] is False and "will not close" in r["message"],
  "terminate_app refuses a Windows process", r)

# ===================================================================
print("\n=== REMOVED FEATURES STAY REMOVED ===\n")
tree = ast.parse(open(os.path.join(ROOT, "app.py"), encoding="utf-8").read())
cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "NetGuardianBridge")
methods = {n.name for n in cls.body if isinstance(n, ast.FunctionDef)}
for gone in ("execute_speed_boost", "block_device"):
    t(gone not in methods, f"bridge no longer offers {gone}")
t({"pause_network_app", "resume_network_app"} <= methods, "Pause/Resume are offered")
t("New-NetFirewallRule" in open(os.path.join(ROOT, "core", "process_monitor.py"),
                               encoding="utf-8").read(),
  "Pause switches off the app's internet with a firewall rule")
shutdown_src = ast.get_source_segment(open(os.path.join(ROOT, "app.py"), encoding="utf-8").read(),
                                      next(n for n in cls.body if isinstance(n, ast.FunctionDef)
                                           and n.name == "shutdown"))
t("clear_all_pauses" in shutdown_src, "closing NetGuardian turns every paused app back on")
r = ProcessMonitor.pause_app("svchost.exe")
t(r["success"] is False, "Windows processes can never be paused", r)
t(not os.path.exists(os.path.join(ROOT, "core", "updater.py")),
  "dev-folder updater file is gone")
pm = open(os.path.join(ROOT, "core", "process_monitor.py"), encoding="utf-8").read()
t("NtSuspendProcess" not in pm and "GetProcessIoCounters" not in pm,
  "no process freezing and no disk-IO 'internet' numbers")
tel = open(os.path.join(ROOT, "core", "network_telemetry.py"), encoding="utf-8").read()
t("autotuninglevel" not in tel, "placebo TCP 'speed boost' removed")
html = open(os.path.join(ROOT, "ui", "netguardian.html"), encoding="utf-8").read()
t("Speed Boost" not in html and "update-available-banner" not in html,
  "no Speed Boost button and no dev-folder update banner in the UI")
t({"check_for_updates", "apply_update"} <= methods,
  "bridge offers the new GitHub updater (check_for_updates / apply_update)")
au = open(os.path.join(ROOT, "core", "auto_update.py"), encoding="utf-8").read()
t("netguardian-releases" in au and "ALLOWED_HOSTS" in au and "verify_file_hash" in au
  and "sha256" in au.lower(),
  "updater talks to GitHub releases only and verifies a sha256 fingerprint")
t("shutil.copy" not in au and "os.listdir" not in au and "glob" not in au,
  "updater never copies from a local dev folder")
t('id="btn-update-now"' in html and "installUpdate()" in html,
  "UI has the one-click update button (hidden until an update exists)")
src = open(os.path.join(ROOT, "app.py"), encoding="utf-8").read()
t("advfirewall firewall add rule" not in src, "app never creates PC-only firewall 'blocks'")
t('"runas"' in src and "--elevated" in src, "app asks for admin once at launch")

# ===================================================================
print("\n=== ROUTER BLOCK LISTS ARE NEVER WIPED ===\n")
from core import router_client as rc  # noqa: E402

t(rc.ADAPTER_STATUS["huawei"]["block"] is False,
  "Huawei Kick is not advertised until it is built on the real endpoints")


class FakeRouter(rc.RouterClient):
    def __init__(self, vendor, blacklist):
        super().__init__("192.168.0.1", "admin", "pw", vendor=vendor)
        self._logged_in = True
        self.blacklist = list(blacklist)
        self.calls = []

    def _request(self, path, data=None, method="GET", headers=None):
        self.calls.append((path, data))
        if path == "/goform/getBlackList":
            return 200, "\n".join(self.blacklist)
        if path == "/goform/setBlackList":
            from urllib.parse import parse_qs
            form = parse_qs(data.decode())
            self.posted = form
            self.blacklist = [m for m in form.get("blackList", [""])[0].split("\n")[1:] if m]
            return 200, "ok"
        return 404, ""


hw = FakeRouter("huawei", [])
r1, r2 = hw.block_device("aa:bb:cc:dd:ee:01"), hw.unblock_device("aa:bb:cc:dd:ee:01")
t(not r1["ok"] and not r2["ok"] and hw.calls == [],
  "Huawei Kick/Unblock refuse honestly and send NOTHING to the router", hw.calls)
t("Nothing was changed" in r1["message"] and "Nothing was changed" in r2["message"],
  "and say nothing was changed")

macs = ["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02", "aa:bb:cc:dd:ee:03"]
tenda = FakeRouter("tenda", macs)
r = tenda.unblock_device("aa:bb:cc:dd:ee:02")
t(r["ok"] and tenda.blacklist == ["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:03"],
  "Tenda unblock removes only that device; the others stay blocked", tenda.blacklist)
t(tenda.posted.get("blackEn") == ["1"], "Tenda block list stays switched on")
tenda2 = FakeRouter("tenda", macs[:1])
tenda2.block_device("aa:bb:cc:dd:ee:09")
t(set(tenda2.blacklist) == {"aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:09"},
  "Tenda block adds to the list instead of replacing it", tenda2.blacklist)

print("\n" + ("ALL PHASE-1 TRUTH CHECKS PASSED" if ok else "SOME CHECKS FAILED"))
sys.exit(0 if ok else 1)
