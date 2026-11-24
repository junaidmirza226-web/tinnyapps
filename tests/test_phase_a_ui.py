"""Part A: maker names, saved UI choices, Day/Night, folding sections, sorting."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from core import config                      # noqa: E402
from core.maker_lookup import is_private_mac, kind_for_maker, maker_for_mac  # noqa: E402

fails = []


def check(label, ok):
    print(("  OK " if ok else "  FAIL ") + label)
    if not ok:
        fails.append(label)


check("known maker found from a real address", maker_for_mac("F0:18:98:11:22:33") == "Apple")
check("private phone address gives no guessed maker", maker_for_mac("9A:11:22:33:44:55") is None)
check("private address detected", is_private_mac("da:a1:19:00:00:00") and not is_private_mac("f0:18:98:00:00:00"))
check("maker list is large (full public list bundled)", maker_for_mac("00:50:56:00:00:00") is not None)
check("kind label from maker", kind_for_maker("Apple") == "Apple device" and kind_for_maker("Unknown Co") is None)

# Preferences: only known keys and safe values are saved
tmp = os.path.join(ROOT, "tests", "_tmp_cfg.json")
orig_path = config.CONFIG_PATH
config.CONFIG_PATH = tmp
try:
    check("good theme saved", config.set_ui_pref("theme", "dark") and config.get_ui_prefs()["theme"] == "dark")
    check("bad theme refused", not config.set_ui_pref("theme", "purple"))
    check("unknown key refused", not config.set_ui_pref("evil", "x"))
    check("folded list saved", config.set_ui_pref("collapsed", ["devices-card"]) and config.get_ui_prefs()["collapsed"] == ["devices-card"])
    check("bad folded list refused", not config.set_ui_pref("collapsed", "devices-card"))
finally:
    config.CONFIG_PATH = orig_path
    if os.path.exists(tmp):
        os.remove(tmp)

read = lambda p: open(os.path.join(ROOT, p), encoding="utf-8").read()   # noqa: E731
css, js, html, spec = read("ui/netguardian.css"), read("ui/netguardian.js"), read("ui/netguardian.html"), read("NetGuardian.spec")
check("CSS supports a forced Day and Night theme", 'data-theme="dark"' in css and 'data-theme="light"' in css)
check("theme button on the top bar", 'id="btn-theme"' in html and "function cycleTheme" in js)
check("sections can fold", "function setupCollapsibleCards" in js and ".card.collapsed" in css)
check("device sort picker and sorter", 'id="device-sort"' in html and "function sortDevices" in js)
check("installer bundles the maker list", "oui.tsv.gz" in spec and "core.maker_lookup" in spec)

if fails:
    print(f"\n{len(fails)} FAILED")
    sys.exit(1)
print("\nALL PASS")
