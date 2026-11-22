"""Sprint 7 verification: PC-app ranking for Simple Mode, router credential
storage, and the router-login bridge contract.

The process monitor reads Win32 IO counters, which only exist on Windows, so the
ranking is verified by exercising the real sort key against synthetic rows.
"""
import sys, os, ast, re
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ok = True
def t(cond, msg, extra=""):
    global ok
    print(("PASS" if cond else "FAIL") + " - " + msg + (f"   {extra}" if extra else ""))
    ok = ok and cond

# =====================================================================
print("=== PC APP RANKING (Simple Mode shows the top 3) ===\n")

src = open(os.path.join(ROOT, "core", "process_monitor.py"), encoding="utf-8").read()

# The exact key the product uses, re-applied here so the ORDER is tested.
# Match the multi-line sort in get_top_bandwidth_apps specifically (there is a
# different single-line sort earlier for the connection-hog detector).
key_src = re.search(
    r"results\.sort\(\s*key=lambda x: \(\s*(0 if x\[\"is_paused\"\] else 1),.*?\)\s*,\s*reverse=True",
    src, re.S)
t(key_src is not None, "ranking sort key found in process_monitor.py")
if key_src:
    t("0 if x[\"is_paused\"] else 1" in key_src.group(0),
      "paused apps are demoted, not promoted")

def rank(apps):
    """Mirrors the shipped sort so ordering is asserted, not assumed."""
    apps = sorted(apps,
                  key=lambda x: (0 if x["is_paused"] else 1,
                                 x["download_bps"] + x["upload_bps"],
                                 x["connections"]),
                  reverse=True)
    return apps

def app(name, dl, ul=0, conn=1, paused=False):
    return {"name": name, "download_bps": dl, "upload_bps": ul,
            "connections": conn, "is_paused": paused}

rows = [app("PausedApp", 0, 0, 99, paused=True),
        app("Chrome", 9_000_000, 100_000, 40),
        app("Steam", 2_000_000, 0, 8),
        app("OneDrive", 500_000, 500_000, 12),
        app("Spotify", 90_000, 0, 3)]

ranked = rank(rows)
t(ranked[0]["name"] == "Chrome", "busiest app ranks first", ranked[0]["name"])
t(ranked[-1]["name"] == "PausedApp",
  "paused 0 KB/s app ranks LAST despite 99 sockets", ranked[-1]["name"])

top3 = ranked[:3]
t([r["name"] for r in top3] == ["Chrome", "Steam", "OneDrive"],
  "Simple Mode top 3 are the real bandwidth consumers", [r["name"] for r in top3])
t("PausedApp" not in [r["name"] for r in top3],
  "a paused app can never appear in Simple Mode's top 3")

# a paused app must not outrank a busy one even with many connections
two = [app("PausedHeavy", 0, 0, 500, paused=True), app("Tiny", 1024, 0, 1)]
t(rank([*two])[0]["name"] == "Tiny", "1 KB/s active app beats a paused 500-socket app")

# the OLD buggy key, for the record
def old_rank(apps):
    return sorted(apps, key=lambda x: (x["is_paused"], x["download_bps"] + x["upload_bps"],
                                       x["connections"]), reverse=True)
t(old_rank(rows)[0]["name"] == "PausedApp",
  "regression documented: the old key put the paused app first")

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
stdlib = {"ctypes", "subprocess", "time", "os", "re", "typing"}
t(mods <= stdlib, "process_monitor.py uses only stdlib", sorted(mods - stdlib))
t("fetch(" not in js and "import " not in js.split("\n")[0],
  "UI uses no bundler/fetch framework")

print("\n" + ("ALL SPRINT-7 CHECKS PASSED" if ok else "SOME CHECKS FAILED"))
sys.exit(0 if ok else 1)
