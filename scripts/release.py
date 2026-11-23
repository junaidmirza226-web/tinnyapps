"""Publish a NetGuardian release (the finished exe only, never the source).

    py -3 scripts/release.py 2.6.1            # bump version, build, publish
    py -3 scripts/release.py 2.6.1 --no-bump  # publish current core/version.py as-is
    py -3 scripts/release.py 2.6.1 --dry-run  # build + fingerprint, do not publish

Needs the GitHub command-line tool (`gh`) signed in. Builds stay out of git.
"""
import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VERSION_FILE = os.path.join(ROOT, "core", "version.py")
DIST = os.path.join(ROOT, "dist_release")   # separate folder: a running dist\NetGuardian.exe can't be overwritten
EXE = os.path.join(DIST, "NetGuardian.exe")
HASH = EXE + ".sha256"
REPO = "junaidmirza226-web/netguardian-releases"


def find_gh() -> str:
    gh = shutil.which("gh")
    if gh:
        return gh
    for p in (r"C:\Program Files\GitHub CLI\gh.exe",
              os.path.expandvars(r"%LOCALAPPDATA%\Programs\GitHub CLI\gh.exe")):
        if os.path.exists(p):
            return p
    sys.exit("GitHub's 'gh' tool was not found. Install it and run: gh auth login")


def set_version(v: str) -> None:
    s = open(VERSION_FILE, encoding="utf-8").read()
    s = re.sub(r'CURRENT_VERSION\s*=\s*"[^"]*"', f'CURRENT_VERSION = "{v}"', s)
    open(VERSION_FILE, "w", encoding="utf-8", newline="\n").write(s)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("version", help="e.g. 2.6.1")
    ap.add_argument("--no-bump", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--notes", default="")
    a = ap.parse_args()
    v = a.version.lstrip("vV")
    if not re.fullmatch(r"\d+\.\d+\.\d+", v):
        sys.exit("Version must look like 2.6.1")

    gh = None if a.dry_run else find_gh()
    if not a.no_bump:
        set_version(v)
    else:
        cur = re.search(r'CURRENT_VERSION\s*=\s*"([^"]+)"', open(VERSION_FILE, encoding="utf-8").read()).group(1)
        if cur != v:
            sys.exit(f"core/version.py says {cur}, not {v}; drop --no-bump or fix it")

    subprocess.run([sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--distpath", DIST,
                    "--workpath", os.path.join(ROOT, "build", "release"), "NetGuardian.spec"],
                   cwd=ROOT, check=True)
    h = hashlib.sha256(open(EXE, "rb").read()).hexdigest()
    open(HASH, "w", encoding="ascii", newline="\n").write(f"{h}  NetGuardian.exe\n")
    print(f"built {EXE}\nsha256 {h}")
    if a.dry_run:
        return
    subprocess.run([gh, "release", "create", f"v{v}", EXE, HASH, "--repo", REPO,
                    "--title", f"NetGuardian v{v}",
                    "--notes", a.notes or f"NetGuardian v{v}"], check=True)
    print(f"published v{v} to https://github.com/{REPO}/releases/tag/v{v}")


if __name__ == "__main__":
    main()
