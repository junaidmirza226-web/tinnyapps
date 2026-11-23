"""Unit tests for the one-click updater: version compare, host allow-list,
hash-mismatch refusal, safe swap + rollback. No network needed."""
import hashlib
import os
import sys
import tempfile
import urllib.error
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from core import auto_update as au  # noqa: E402

ok = True


def t(cond, msg):
    global ok
    print(("PASS" if cond else "FAIL") + " - " + msg)
    ok = ok and bool(cond)


print("=== VERSION COMPARISON ===")
t(au.is_newer("v2.6.1", "2.6.0"), "2.6.1 is newer than 2.6.0")
t(au.is_newer("v2.10.0", "2.9.9"), "2.10.0 beats 2.9.9 (numeric, not text)")
t(not au.is_newer("v2.6.0", "2.6.0"), "same version is not an update")
t(not au.is_newer("v2.5.9", "2.6.0"), "older version is not an update")
t(au.is_newer("v2.7", "2.6.9"), "short tags compare correctly")
t(not au.is_newer("v2.7.0-beta", "2.6.0"), "pre-release tags are ignored")
t(not au.is_newer("latest", "2.6.0") and not au.is_newer("", "2.6.0"), "junk tags are ignored")

print("\n=== HOST ALLOW-LIST ===")
good = ["https://api.github.com/repos/x/y/releases/latest",
        "https://github.com/junaidmirza226-web/netguardian-releases/releases/download/v1/NetGuardian.exe",
        "https://objects.githubusercontent.com/abc"]
bad = ["http://github.com/x", "https://evil.com/NetGuardian.exe",
       "https://github.com.evil.com/x", "https://evil.com/github.com",
       "https://user:pw@github.com/x", "https://github.com:8443/x",
       "ftp://github.com/x", "file:///C:/x.exe", ""]
for u in good:
    t(au.is_allowed_url(u), f"allowed: {u[:60]}")
for u in bad:
    t(not au.is_allowed_url(u), f"refused: {u[:60] or '(empty)'}")

print("\n=== HASH VERIFICATION ===")
d = tempfile.mkdtemp()
f = os.path.join(d, "x.exe")
open(f, "wb").write(b"hello")
real = au.sha256_of_file(f)
t(au.verify_file_hash(f, real), "correct fingerprint accepted")
t(au.verify_file_hash(f, real.upper()), "fingerprint compare ignores case")
t(not au.verify_file_hash(f, "0" * 64), "wrong fingerprint refused")
t(not au.verify_file_hash(f, "abc"), "malformed fingerprint refused")
t(au.parse_hash_file(real + "  NetGuardian.exe\n") == real, "sha256sum-style file parses")
t(au.parse_hash_file("<html>404</html>") is None, "error page is not a fingerprint")

# download_and_verify: mismatch -> refuse and delete the file
orig = (au._get_text, au._download)
BLOB = b"x" * (2 * 1024 * 1024)
au._get_text = lambda url, limit=4096: "0" * 64 + "  NetGuardian.exe"
au._download = lambda url, dest, max_bytes=0: open(dest, "wb").write(BLOB)
info = {"exe_url": au.RELEASE_DOWNLOAD_PREFIX + "v9/NetGuardian.exe",
        "hash_url": au.RELEASE_DOWNLOAD_PREFIX + "v9/NetGuardian.exe.sha256"}
dest = os.path.join(d, "dl.bin")
try:
    au.download_and_verify(info, dest)
    refused = False
except ValueError:
    refused = True
t(refused and not os.path.exists(dest), "hash mismatch -> update refused and file deleted")
au._get_text = lambda url, limit=4096: hashlib.sha256(BLOB).hexdigest()
au.download_and_verify(info, dest)
t(os.path.exists(dest), "matching fingerprint -> file kept")
try:
    au.download_and_verify({"exe_url": "https://evil.com/a.exe", "hash_url": info["hash_url"]}, dest)
    refused = False
except ValueError:
    refused = True
t(refused, "non-GitHub download address refused")
au._get_text, au._download = orig

print("\n=== SAFE SWAP + ROLLBACK ===")
d2 = tempfile.mkdtemp()
exe = os.path.join(d2, "NetGuardian.exe")
new = os.path.join(d2, "NetGuardian.new.exe")
open(exe, "wb").write(b"OLD")
open(new, "wb").write(b"NEW")
started = []
au.swap_and_start(new, exe, start=lambda p: started.append(p))
t(open(exe, "rb").read() == b"NEW" and open(os.path.join(d2, au.OLD_NAME), "rb").read() == b"OLD"
  and started == [exe], "swap: new in place, old kept as NetGuardian.old.exe, new started")
t(au.cleanup_old_exe(exe) and not os.path.exists(os.path.join(d2, au.OLD_NAME)),
  "new copy deletes NetGuardian.old.exe at start")

d3 = tempfile.mkdtemp()
exe = os.path.join(d3, "NetGuardian.exe")
new = os.path.join(d3, "NetGuardian.new.exe")
open(exe, "wb").write(b"OLD")
open(new, "wb").write(b"NEW")


def boom(p):
    raise OSError("cannot start")


try:
    au.swap_and_start(new, exe, start=boom)
except OSError:
    pass
t(open(exe, "rb").read() == b"OLD" and not os.path.exists(os.path.join(d3, au.OLD_NAME)),
  "failed start -> old exe put back")

print("\n=== SOURCE RUNS NEVER SWAP ===")
t(not au.is_frozen(), "tests run from source")
r = au.apply_update({"state": "available"})
t(r["ok"] is False, "apply_update refuses when running from source")

print("\n=== OFFLINE / NO RELEASE ARE QUIET ===")
orig_json = au._get_json


def raise_(e):
    def f(url):
        raise e
    return f


au._get_json = raise_(urllib.error.URLError("no network"))
t(au.check_for_update()["state"] == "offline", "offline -> state offline")
au._get_json = raise_(urllib.error.HTTPError(au.LATEST_URL, 404, "nf", {}, None))
t(au.check_for_update()["state"] == "no_release", "404 -> state no_release")
au._get_json = lambda url: {"tag_name": "v99.0.0", "assets": [
    {"name": au.EXE_ASSET, "browser_download_url": au.RELEASE_DOWNLOAD_PREFIX + "v99.0.0/NetGuardian.exe"},
    {"name": au.HASH_ASSET, "browser_download_url": au.RELEASE_DOWNLOAD_PREFIX + "v99.0.0/NetGuardian.exe.sha256"}]}
r = au.check_for_update()
t(r["state"] == "available" and r["latest"] == "99.0.0" and r["can_install"] is False,
  "newer release found; from source it is report-only")
au._get_json = lambda url: {"tag_name": "v99.0.0", "assets": [
    {"name": au.EXE_ASSET, "browser_download_url": "https://evil.com/NetGuardian.exe"},
    {"name": au.HASH_ASSET, "browser_download_url": "https://evil.com/NetGuardian.exe.sha256"}]}
t(au.check_for_update()["state"] != "available", "release pointing to a non-GitHub host is ignored")
au._get_json = orig_json

print("\n" + ("ALL AUTO-UPDATE CHECKS PASSED" if ok else "SOME CHECKS FAILED"))
sys.exit(0 if ok else 1)
