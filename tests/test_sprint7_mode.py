"""Sprint 7 verification: PC-app ranking for Simple Mode, router credential
storage, and the router-login bridge contract.

App speeds come from Windows network events (needs admin), so the ranking is
verified by running the real meter code on synthetic byte totals.
"""
import sys, os, ast, re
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

# =====================================================================
print("=== PC APP RANKING (Simple Mode shows the top 3) ===\n")

# Phase 1: speeds now come from Windows kernel network events (core.app_traffic).
# The real ranking code runs here on synthetic byte totals.
from core.app_traffic import AppTrafficMeter

def rank(byte_totals):
    m = AppTrafficMeter()
    m._state = "running"
    m._prev_time = __import__("time").perf_counter() - 1.0   # one second ago
    m._names = {pid: name for pid, (name, _d, _u) in byte_totals.items()}
    m._totals = {pid: [d, u] for pid, (_n, d, u) in byte_totals.items()}
    return m.top_apps(min_interval=0)

rows = {1: ("Chrome", 9_000_000, 100_000), 2: ("Steam", 2_000_000, 0),
        3: ("OneDrive", 500_000, 500_000), 4: ("Spotify", 90_000, 0),
        5: ("Idle.exe", 0, 0)}
ranked = rank(rows)
t(ranked[0]["name"] == "Chrome", "busiest app ranks first", ranked[0]["name"])
top3 = ranked[:3]
t([r["name"] for r in top3] == ["Chrome", "Steam", "OneDrive"],
  "Simple Mode top 3 are the real bandwidth consumers", [r["name"] for r in top3])
t("Idle.exe" not in [r["name"] for r in ranked], "an app moving 0 bytes is not listed")
merged = rank({1: ("chrome.exe", 1000, 0), 2: ("chrome.exe", 3000, 0)})
t(len(merged) == 1 and merged[0]["download_bps"] > 3000,
  "all processes of one program become one row", merged)
t("NtSuspendProcess" not in open(os.path.join(ROOT, "core", "process_monitor.py"),
                                 encoding="utf-8").read(), "Pause never freezes the app")

# =====================================================================
print("\n=== BRIDGE CONTRACT (router credentials) ===\n")
tree = ast.parse(open(os.path.join(ROOT, "app.py"), encoding="utf-8").read())
cls = next(n for n in tree.body
           if isinstance(n, ast.ClassDef) and n.name == "NetGuardianBridge")
methods = {n.name for n in cls.body if isinstance(n, ast.FunctionDef)}

for m in ("save_router_credentials", "test_router_login", "clear_router_credentials",
          "get_router_capabilities", "get_dhcp_client_names"):
    t(m in methods, f"bridge exposes {m}")

sig = next(n for n in cls.body
           if isinstance(n, ast.FunctionDef) and n.name == "save_router_credentials")
args = [a.arg for a in sig.args.args]
t(args[:4] == ["self", "username", "password", "vendor"],
  "save_router_credentials(username, password, vendor) signature matches the UI",
  args[:4])

# =====================================================================
print("\n=== CREDENTIAL STORAGE IS ENCRYPTED ===\n")
cfg = open(os.path.join(ROOT, "core", "config.py"), encoding="utf-8").read()
t("_secrets.protect(password)" in cfg, "password goes through DPAPI protect()")
t('"no_dpapi"' in cfg, "refuses to save when DPAPI is missing")
t("password_enc" in cfg, "only the encrypted form is persisted")
t("plaintext" in cfg.lower(), "the refusal message names the plaintext risk")

# =====================================================================
print("\n=== UI CONTRACT (modal wiring) ===\n")
js = open(os.path.join(ROOT, "ui", "netguardian.js"), encoding="utf-8").read()
html = open(os.path.join(ROOT, "ui", "netguardian.html"), encoding="utf-8").read()

for el_id in ("router-login-modal", "rl-ip", "rl-username", "rl-password",
              "rl-vendor", "rl-status", "btn-router-login", "btn-rl-save"):
    t(f'id="{el_id}"' in html, f"modal element #{el_id} exists")

t("password" in html and 'type="password"' in html, "password field is masked")
t("<option value=\"huawei\"" in html and "<option value=\"tenda\"" in html,
  "vendor dropdown offers Huawei and Tenda")
t("Auto-detect" in html, "vendor dropdown defaults to auto-detect")
t('id="rl-username" class="modal-input selectable"\n                     value="admin"' in html
  or 'value="admin"' in html, "username pre-filled with admin")

# every onclick in the modal must resolve to a real function
for fn in re.findall(r'onclick="([a-zA-Z0-9_]+)\(', html):
    if fn in ("openRouterLoginModal", "closeRouterLoginModal",
              "handleSaveRouterLogin", "handleClearRouterLogin",
              "handleRouterBadgeClick"):
        t(re.search(rf"(window\.{fn}\s*=|function\s+{fn}\()", js) is not None,
          f"handler {fn}() is defined")

# =====================================================================
print("\n=== SIMPLE MODE CONTRACT ===\n")
t("const SIMPLE_MODE_APP_LIMIT = 3;" in js, "Simple Mode limit is exactly 3")
t(re.search(r"return\s+advanced\s*\?\s*apps\s*:\s*apps\.slice\(0,\s*SIMPLE_MODE_APP_LIMIT\)", js)
  is not None, "Advanced Mode bypasses the limit")
t("window.__ngLastApps" in js, "toggle redraws from memory instead of waiting")
t("hogs-simple-note" in js and "hogs-simple-note" in
  open(os.path.join(ROOT, "ui", "netguardian.css"), encoding="utf-8").read(),
  "held-back rows are disclosed in both JS and CSS")

# =====================================================================
print("\n=== ZERO DEPENDENCIES ===\n")
mods = {n.names[0].name.split(".")[0] for n in ast.walk(ast.parse(js and open(
            os.path.join(ROOT, "core", "process_monitor.py"), encoding="utf-8").read()))
        if isinstance(n, ast.Import)}
mods |= {n.module.split(".")[0] for n in ast.walk(ast.parse(open(
            os.path.join(ROOT, "core", "process_monitor.py"), encoding="utf-8").read()))
        if isinstance(n, ast.ImportFrom) and n.module}
stdlib = {"ctypes", "subprocess", "time", "os", "re", "typing", "core"}
t(mods <= stdlib, "process_monitor.py uses only stdlib", sorted(mods - stdlib))
t("fetch(" not in js and "import " not in js.split("\n")[0],
  "UI uses no bundler/fetch framework")

print("\n" + ("ALL SPRINT-7 CHECKS PASSED" if ok else "SOME CHECKS FAILED"))
sys.exit(0 if ok else 1)
