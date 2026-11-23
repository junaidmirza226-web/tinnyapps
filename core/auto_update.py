"""
One-click automatic updates for NetGuardian (stdlib only).

How it works, in plain words:
  * Finished apps are published on a PUBLIC GitHub page that holds no source
    code: https://github.com/junaidmirza226-web/netguardian-releases
  * check_for_update() asks GitHub (no sign-in, no token) for the latest
    release and compares its number with the version of this app.
  * apply_update() runs only when the user clicks the button. It downloads the
    new NetGuardian.exe and its NetGuardian.exe.sha256 fingerprint over HTTPS
    from GitHub servers only, refuses to continue if the fingerprint does not
    match, swaps the files, starts the new copy and closes this one.
  * If anything fails during the swap, the old exe is put back.
  * Running from source (python app.py) never swaps anything; it only reports.
"""

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional, Tuple

from core.version import CURRENT_VERSION

REPO = "junaidmirza226-web/netguardian-releases"
LATEST_URL = f"https://api.github.com/repos/{REPO}/releases/latest"
RELEASE_DOWNLOAD_PREFIX = f"https://github.com/{REPO}/releases/download/"
EXE_ASSET = "NetGuardian.exe"
HASH_ASSET = "NetGuardian.exe.sha256"

# Only these servers are ever contacted (every redirect hop is re-checked).
ALLOWED_HOSTS = frozenset({
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
})

MAX_EXE_BYTES = 300 * 1024 * 1024     # refuse absurdly large downloads
MIN_EXE_BYTES = 1 * 1024 * 1024       # refuse empty/error-page "downloads"
TIMEOUT_S = 20
OLD_NAME = "NetGuardian.old.exe"
NEW_NAME = "NetGuardian.new.exe"


# --------------------------------------------------------------------------
# Small pure helpers (covered by unit tests)
# --------------------------------------------------------------------------
def parse_version(text: str) -> Optional[Tuple[int, ...]]:
    """'v2.6.1' / '2.6.1' -> (2, 6, 1). Anything else (e.g. 'v2.6.1-beta') -> None."""
    if not isinstance(text, str):
        return None
    m = re.fullmatch(r"[vV]?(\d+(?:\.\d+){0,3})", text.strip())
    if not m:
        return None
    return tuple(int(p) for p in m.group(1).split("."))


def is_newer(latest: str, current: str) -> bool:
    """True only if `latest` is a clean version number higher than `current`."""
    a, b = parse_version(latest), parse_version(current)
    if a is None or b is None:
        return False
    n = max(len(a), len(b))
    pad = lambda t: t + (0,) * (n - len(t))   # noqa: E731
    return pad(a) > pad(b)


def is_allowed_url(url: str) -> bool:
    """HTTPS and a GitHub host from the allow-list, nothing else."""
    try:
        p = urllib.parse.urlparse(url)
    except Exception:
        return False
    return (p.scheme == "https" and (p.hostname or "").lower() in ALLOWED_HOSTS
            and not p.username and not p.password and p.port in (None, 443))


def sha256_of_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_hash_file(text: str) -> Optional[str]:
    """Accepts 'abc...  NetGuardian.exe' or just the 64-hex digest."""
    m = re.match(r"\s*([0-9a-fA-F]{64})(?:\s|$)", text or "")
    return m.group(1).lower() if m else None


def verify_file_hash(path: str, expected_hex: str) -> bool:
    expected = (expected_hex or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        return False
    return sha256_of_file(path) == expected


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


# --------------------------------------------------------------------------
# Network (GitHub hosts only, every redirect hop checked)
# --------------------------------------------------------------------------
class _CheckedRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not is_allowed_url(newurl):
            raise urllib.error.URLError(f"redirect to a non-GitHub address refused: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open(url: str, accept: str = "*/*"):
    if not is_allowed_url(url):
        raise urllib.error.URLError(f"address is not on the GitHub allow-list: {url}")
    opener = urllib.request.build_opener(_CheckedRedirects())
    req = urllib.request.Request(url, headers={
        "User-Agent": "NetGuardian-updater",
        "Accept": accept,
    })
    return opener.open(req, timeout=TIMEOUT_S)


def _get_json(url: str) -> Any:
    with _open(url, "application/vnd.github+json") as r:
        return json.loads(r.read(2 * 1024 * 1024).decode("utf-8"))


def _get_text(url: str, limit: int = 4096) -> str:
    with _open(url) as r:
        return r.read(limit).decode("utf-8", "replace")


def _download(url: str, dest: str, max_bytes: int = MAX_EXE_BYTES) -> None:
    total = 0
    with _open(url) as r, open(dest, "wb") as out:
        while True:
            chunk = r.read(256 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("download is larger than expected")
            out.write(chunk)


# --------------------------------------------------------------------------
# Check
# --------------------------------------------------------------------------
def _result(state: str, message: str = "", **extra) -> Dict[str, Any]:
    d = {"state": state, "current": CURRENT_VERSION, "message": message,
         "can_install": False}
    d.update(extra)
    return d


def check_for_update() -> Dict[str, Any]:
    """Never raises. state is one of:
    up_to_date | available | no_release | offline | error"""
    try:
        data = _get_json(LATEST_URL)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return _result("no_release", "No published version yet.")
        return _result("error", "Could not check for updates right now.")
    except (urllib.error.URLError, OSError, TimeoutError):
        return _result("offline", "Could not reach GitHub (offline?).")
    except Exception:
        return _result("error", "Could not check for updates right now.")

    try:
        tag = str(data.get("tag_name", ""))
        if data.get("draft") or data.get("prerelease"):
            return _result("up_to_date", "You have the latest version.")
        if not is_newer(tag, CURRENT_VERSION):
            return _result("up_to_date", "You have the latest version.", latest=tag.lstrip("vV"))
        assets = {a.get("name"): a.get("browser_download_url", "")
                  for a in data.get("assets", []) if isinstance(a, dict)}
        exe_url, hash_url = assets.get(EXE_ASSET, ""), assets.get(HASH_ASSET, "")
        for u in (exe_url, hash_url):
            if not (u.startswith(RELEASE_DOWNLOAD_PREFIX) and is_allowed_url(u)):
                return _result("up_to_date", "You have the latest version.", latest=tag.lstrip("vV"))
        version = tag.lstrip("vV")
        return _result("available", f"Update available (v{version})", latest=version,
                       exe_url=exe_url, hash_url=hash_url,
                       can_install=is_frozen())
    except Exception:
        return _result("error", "Could not check for updates right now.")


# --------------------------------------------------------------------------
# Install
# --------------------------------------------------------------------------
def download_and_verify(info: Dict[str, Any], dest_path: str) -> None:
    """Downloads the new exe to dest_path; raises ValueError if the fingerprint
    does not match (the file is deleted first)."""
    exe_url, hash_url = info.get("exe_url", ""), info.get("hash_url", "")
    if not (is_allowed_url(exe_url) and is_allowed_url(hash_url)):
        raise ValueError("update address is not allowed")
    expected = parse_hash_file(_get_text(hash_url))
    if not expected:
        raise ValueError("the update's fingerprint file is unreadable")
    _download(exe_url, dest_path)
    size = os.path.getsize(dest_path)
    if size < MIN_EXE_BYTES or not verify_file_hash(dest_path, expected):
        try:
            os.remove(dest_path)
        except OSError:
            pass
        raise ValueError("the downloaded file did not match its fingerprint, so it was discarded")


def swap_and_start(new_path: str, exe_path: str, start=None) -> None:
    """Replace exe_path with new_path and start it. Rolls back on any failure.
    `start` is injectable for tests; default launches the new exe."""
    folder = os.path.dirname(exe_path)
    old_path = os.path.join(folder, OLD_NAME)
    if os.path.exists(old_path):
        os.remove(old_path)
    os.replace(exe_path, old_path)                  # running exe can be renamed on Windows
    try:
        os.replace(new_path, exe_path)
        (start or _start_new)(exe_path)
    except Exception:
        # put the old exe back, whatever happened
        try:
            if os.path.exists(exe_path):
                os.remove(exe_path)
        except OSError:
            pass
        os.replace(old_path, exe_path)
        raise


def _start_new(exe_path: str) -> None:
    env = dict(os.environ)
    env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"      # new copy must unpack its own files
    env.pop("_MEIPASS2", None)
    flags = 0x00000008 | 0x00000200                 # DETACHED_PROCESS | NEW_PROCESS_GROUP
    subprocess.Popen([exe_path, "--elevated", "--after-update"], env=env,
                     cwd=os.path.dirname(exe_path), creationflags=flags, close_fds=True)


def apply_update(info: Dict[str, Any], before_exit=None) -> Dict[str, Any]:
    """Download, verify, swap and start the new version. Returns a result dict;
    on success the caller should exit the process right away."""
    if not is_frozen():
        return {"ok": False, "message": "Updating itself only works in the installed app "
                                        "(not when running from source)."}
    if info.get("state") != "available":
        return {"ok": False, "message": "There is no update to install."}
    exe_path = sys.executable
    folder = os.path.dirname(exe_path)
    tmp = None
    try:
        # download next to the exe so the final move is a same-drive rename
        fd, tmp = tempfile.mkstemp(prefix="NetGuardian.", suffix=".download", dir=folder)
        os.close(fd)
        download_and_verify(info, tmp)
        new_path = os.path.join(folder, NEW_NAME)
        os.replace(tmp, new_path)
        tmp = new_path
        if before_exit:
            before_exit()
        swap_and_start(new_path, exe_path)
        return {"ok": True, "message": "Restarting NetGuardian..."}
    except urllib.error.URLError:
        return {"ok": False, "message": "Could not download the update (offline?). Nothing was changed."}
    except PermissionError:
        return {"ok": False, "message": "Windows would not let NetGuardian replace itself in this folder. "
                                        "Nothing was changed."}
    except Exception as e:
        return {"ok": False, "message": f"The update was not installed and nothing was changed. ({e})"}
    finally:
        if tmp and os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def cleanup_old_exe(exe_path: Optional[str] = None) -> bool:
    """Called at start: remove NetGuardian.old.exe / .new.exe left by an update."""
    if not is_frozen() and exe_path is None:
        return False
    folder = os.path.dirname(exe_path or sys.executable)
    done = True
    for name in (OLD_NAME, NEW_NAME):
        p = os.path.join(folder, name)
        if os.path.exists(p):
            try:
                os.remove(p)
            except OSError:
                done = False        # old process may still be closing; caller retries
    return done
