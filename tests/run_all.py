"""
NetGuardian test runner (zero dependencies).

Runs every suite in tests/ and reports one summary line per suite.

    py -3 tests/run_all.py              # everything
    py -3 tests/run_all.py sprint6      # only suites whose name matches

Why this exists: the earlier scratch tests lived outside the repo and were lost
between sessions, which meant a regression could not be caught. These suites are
committed, so `py -3 tests/run_all.py` is the durable gate.

Tiers that need real Windows hardware (wlanapi / iphlpapi) are covered by
verify_all.py and are skipped automatically off-Windows.
"""

import os
import subprocess
import sys
if hasattr(sys.stdout, "reconfigure"):  # emoji output must not crash a cp1252 console
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def find_suites(pattern: str = "") -> list:
    suites = []
    for name in sorted(os.listdir(HERE)):
        if not name.startswith("test_"):
            continue
        if pattern and pattern.lower() not in name.lower():
            continue
        if name.endswith(".py"):
            suites.append((name, [sys.executable, os.path.join(HERE, name)]))
        elif name.endswith(".js"):
            suites.append((name, ["node", os.path.join(HERE, name)]))
    return suites


def main() -> int:
    pattern = sys.argv[1] if len(sys.argv) > 1 else ""
    suites = find_suites(pattern)
    if not suites:
        print(f"No suites matched {pattern!r}.")
        return 1

    print("#" * 62)
    print(f"  NETGUARDIAN TEST SUITE — {len(suites)} suite(s)")
    print("#" * 62)

    failures = []
    for name, cmd in suites:
        try:
            res = subprocess.run(cmd, cwd=ROOT, capture_output=True,
                                 text=True, encoding="utf-8", errors="replace",
                                 env=dict(os.environ, PYTHONUTF8="1"), timeout=300)
            passed = res.returncode == 0
        except FileNotFoundError as exc:
            print(f"  ⏭️  {name:<34} SKIPPED ({exc.filename} not installed)")
            continue
        except subprocess.TimeoutExpired:
            print(f"  ❌ {name:<34} TIMEOUT")
            failures.append(name)
            continue

        label = "✅ PASS" if passed else "❌ FAIL"
        print(f"  {label}  {name}")
        if not passed:
            failures.append(name)
            tail = (res.stdout or "").strip().splitlines()[-12:]
            for line in tail:
                print(f"        {line}")

    print("#" * 62)
    if failures:
        print(f"  {len(failures)} suite(s) FAILED: {', '.join(failures)}")
        return 1
    print(f"  🎉 ALL {len(suites)} SUITES PASSED")
    print("#" * 62)
    return 0


if __name__ == "__main__":
    sys.exit(main())
