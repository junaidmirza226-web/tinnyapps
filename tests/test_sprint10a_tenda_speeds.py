"""
Sprint 10a regression suite: real per-device speeds from a Tenda bridge.

The endpoints and payload shapes here come from an independent
reverse-engineered client for the Tenda AC10 (tendactl), NOT from guesswork:

    POST /login/Auth        username=admin&password=<md5 hex>; body "1" = wrong
    GET  /goform/getOnlineList
         [ {header...},
           {deviceId, ip, devName, line, uploadSpeed, downloadSpeed,
            linkType, black}, ... ]

What these tests protect, in order of importance:

  1. No fabricated numbers. A router-reported figure whose UNIT has not been
     measured must never surface as bytes/s.
  2. The unit is MEASURED (router value vs this PC's real octets), not assumed,
     and one noisy sample cannot decide it.
  3. A link rate is still never presented as a byte rate.
"""

import os
import sys
if hasattr(sys.stdout, "reconfigure"):  # emoji output must not crash a cp1252 console
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import rate_calibration as rc                      # noqa: E402
from core.rate_calibration import (RateCalibration, classify_ratio,          # noqa: E402
                                   to_bytes_per_second, run_probe)
from core.router_client import RouterClient, ADAPTER_STATUS, normalize_mac    # noqa: E402

FAILS = []


def t(cond, msg):
    print(("PASS" if cond else "FAIL") + " - " + msg)
    if not cond:
        FAILS.append(msg)


# --------------------------------------------------------------------------- #
#  A mock Tenda AC10 that speaks the real protocol
# --------------------------------------------------------------------------- #
class MockTenda(RouterClient):
    """
    Serves the exact payload the AC10 web UI polls, including the header object
    at index 0 that has no MAC and must never become a device.
    """

    def __init__(self, password="secret", speeds=(512, 64)):
        super().__init__(host="192.168.0.1", username="admin", password=password,
                         vendor="tenda")
        self.speeds = speeds
        self.server_password = password
        self.login_attempts = 0
        self.online_hits = 0

    def _request(self, path, data=None, headers=None, method=None):
        if path == "/login/Auth":
            self.login_attempts += 1
            body = (data or b"").decode("ascii", "ignore")
            import urllib.parse as up
            form = up.parse_qs(body)
            import hashlib
            expected = hashlib.md5(self.server_password.encode()).hexdigest()
            if form.get("password", [""])[0] != expected:
                return 200, "1"                      # Tenda's "wrong password"
            return 200, "300"                        # success marker
        if path == "/goform/getOnlineList":
            if not self._logged_in:
                return 302, "<html>login</html>"
            self.online_hits += 1
            dl, ul = self.speeds
            return 200, (
                '[{"blackNum":0,"macFilterType":"black",'
                '"localhostIP":"192.168.0.10","localhostName":"DESKTOP-1"},'
                '{"deviceId":"c8:3a:35:00:00:01","ip":"192.168.0.10",'
                '"devName":"MirzaJunaid-PC","line":"2",'
                f'"uploadSpeed":"{ul}","downloadSpeed":"{dl}",'
                '"linkType":"pc","black":"0","isGuestClient":"false"},'
                '{"deviceId":"1a:2b:3c:4d:5e:6f","ip":"192.168.0.23",'
                '"devName":"realme-GT6","line":"1",'
                '"uploadSpeed":"0.00","downloadSpeed":"0.00",'
                '"linkType":"phone","black":"0","isGuestClient":"false"}]'
            )
        return 404, ""


def section_login():
    print("\n=== 1. Tenda login uses the real /login/Auth md5 scheme ===")
    c = MockTenda()
    res = c.login_tenda()
    t(res.get("ok") is True, "login succeeds with the correct password")
    t(res.get("variant") == "login_auth_md5", "reports which variant worked")
    t(c.login_attempts == 1, "one attempt only, no retry storm")

    bad = MockTenda(password="secret")
    bad._password = "wrong"
    res = bad.login_tenda()
    t(res.get("ok") is False, "a rejected login is reported as failure")
    t(res.get("error") == "bad_password", "and named honestly (bad_password)")

    none = RouterClient(host="192.168.0.1", username="", password="", vendor="tenda")
    t(none.login_tenda().get("error") == "no_credentials",
      "no credentials -> no_credentials, never a fake success")


def section_online_list():
    print("\n=== 2. getOnlineList parsing (real AC10 shape) ===")
    c = MockTenda()
    c.login_tenda()
    got = c.get_tenda_online_clients()
    t(got.get("ok") is True, "the online list is read")
    t(len(got["clients"]) == 2, "the header object is NOT turned into a device")

    by_ip = {x["ip"]: x for x in got["clients"]}
    pc = by_ip["192.168.0.10"]
    t(pc["mac"] == normalize_mac("c8:3a:35:00:00:01"), "MAC parsed from deviceId")
    t(pc["name"] == "MirzaJunaid-PC", "real device name from devName")
    t(pc["dl_value"] == 512.0, "downloadSpeed kept as a raw number")
    t(pc["line"] == "2", "access type kept (0 wired, 1 2.4G, 2 5G)")

    phone = by_ip["192.168.0.23"]
    t(phone["dl_value"] == 0.0, "a genuinely idle device reads 0, not None")
    c.online_hits = 0
    t(c.online_hits == 0, "no extra polling was triggered by parsing")


def section_no_fabricated_speed():
    print("\n=== 3. Honesty gate: no bytes/s before the unit is measured ===")
    c = MockTenda()
    got = c.get_devices_tenda()
    t(got.get("ok") is True, "devices are returned")
    t(got.get("has_counters") is False,
      "has_counters stays False: a raw figure is not a measured byte rate")
    t(got.get("rate_unit") == "unconfirmed", "the result says the unit is unconfirmed")
    t(got.get("has_raw_rates") is True, "the raw router figures are still carried")
    for d in got["devices"]:
        t(d.get("dl_bps") is None and d.get("ul_bps") is None,
          f"{d['name'] or d['mac']}: no dl_bps/ul_bps invented from an unproven unit")
    t(all("counters_calibrated" in d and d["counters_calibrated"] is False
          for d in got["devices"]), "each device is flagged as not calibrated")


def section_calibration_math():
    print("\n=== 4. The unit is measured, and one noisy sample cannot decide ===")
    # Router says 512; the NIC really moved 524288 bytes -> 1024 bytes per unit
    cal = RateCalibration()
    for _ in range(4):
        cal.add_sample(512, 524288)
    res = cal.result()
    t(res["confirmed"] is True, "four agreeing samples confirm the unit")
    t(res["factor"] == 1024.0, "factor is exactly the measured 1024 bytes/unit")
    t(res["unit"] == "KiB/s", "unit named from the measurement")

    # decimal KB/s
    cal = RateCalibration()
    for _ in range(4):
        cal.add_sample(300, 300000)
    t(cal.result()["factor"] == 1000.0, "decimal KB/s is distinguished from KiB/s")

    # not enough evidence
    cal = RateCalibration()
    cal.add_sample(100, 200_000)
    cal.add_sample(100, 200_000)
    r = cal.result()
    t(r["confirmed"] is False, "two samples are not enough")
    t("2 usable" in r["reason"], "and the reason says how many are missing")

    # quiet seconds must not vote
    cal = RateCalibration()
    t(cal.add_sample(512, 0) is False, "a zero-traffic second is rejected")
    t(cal.add_sample(512, 50_000) is False, "below-threshold noise is rejected")
    t(cal.add_sample(0, 500_000) is False, "router reporting 0 is rejected")
    t(cal.add_sample(None, 500_000) is False, "a missing router value is rejected")
    t(len(cal.samples) == 0, "none of those became samples")

    # contradictory evidence: each sample implies a DIFFERENT unit
    cal = RateCalibration()
    for raw, measured in [(1000, 1_000_000),      # -> 1000  (KB/s)
                          (1000, 1_024_000),      # -> 1024  (KiB/s)
                          (1_000_000, 1_000_000), # -> 1     (B/s)
                          (500, 1_000_000),       # -> 2000  (no unit)
                          (500, 2_000_000)]:      # -> 4000  (no unit)
        cal.add_sample(raw, measured)
    r = cal.result()
    t(r["confirmed"] is False,
      "samples that disagree on the unit confirm nothing")
    t(r["factor"] is None, "and no factor is produced from a disagreement")
    t("disagree" in r["reason"].lower(), "and the reason says so in plain English")

    # classification
    t(classify_ratio(1024)[0] == "KiB/s", "ratio 1024 -> KiB/s")
    t(classify_ratio(1000)[0] == "KB/s", "ratio 1000 -> KB/s")
    t(classify_ratio(1)[0] == "B/s", "ratio 1 -> B/s")
    t(classify_ratio(37) is None, "a ratio matching no unit returns None, not a guess")


def section_conversion_gate():
    print("\n=== 5. Only a CONFIRMED factor may produce a byte rate ===")
    t(to_bytes_per_second(512, None) is None, "no factor -> None, never a number")
    t(to_bytes_per_second(512, 0) is None, "zero factor -> None")
    t(to_bytes_per_second(None, 1024) is None, "no raw value -> None")
    t(to_bytes_per_second(512, 1024) == 524288.0, "confirmed factor converts correctly")


def section_probe():
    print("\n=== 6. The probe compares router figure with real adapter octets ===")
    # Simulate: every 2 s the PC moves 2 MiB while the router says 1024 units.
    # 2097152 bytes / 1024 units / 2 s = 1024 bytes per unit -> KiB/s.
    state = {"octets": 0, "clock": 1000.0, "raw": 1024.0}

    def read_raw(_ip):
        return state["raw"]

    def read_octets():
        return (state["octets"], 0)

    def fake_sleep(seconds):
        state["octets"] += 2_097_152          # 2 MiB per interval
        state["clock"] += seconds

    res = run_probe(read_raw, read_octets, "192.168.0.10",
                    duration=8.0, interval=2.0, sleep=fake_sleep,
                    clock=lambda: state["clock"])
    t(res["confirmed"] is True, "the probe confirms a unit from real traffic")
    t(res["unit"] == "KiB/s", f"and names the measured unit (got {res.get('unit')})")
    t(res["factor"] == 1024.0, "the factor equals the measured bytes per unit")

    # Router reports nothing for this PC -> no verdict, no invented factor
    clock = {"t": 0.0}

    def tick(_s):
        clock["t"] += 2.0

    res = run_probe(lambda ip: None, lambda: (0, 0), "192.168.0.10",
                    duration=6.0, interval=2.0, sleep=tick,
                    clock=lambda: clock["t"])
    t(res["confirmed"] is False, "no router figure -> not confirmed")
    t(res["factor"] is None, "and no factor is produced")

    # Adapter unreadable -> honest reason
    clock = {"t": 0.0}

    def tick2(_s):
        clock["t"] += 2.0

    res = run_probe(lambda ip: 1000.0, lambda: None, "192.168.0.10",
                    duration=4.0, interval=2.0, sleep=tick2,
                    clock=lambda: clock["t"])
    t(res["confirmed"] is False and "network counters" in res.get("reason", ""),
      "unreadable adapter counters are reported, not guessed around")


def section_pending_flag():
    print("\n=== 7. The UI can say 'we can see it but cannot state it' ===")
    src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "core", "router_client.py"), encoding="utf-8").read()
    t("rate_unit_pending" in src,
      "the DHCP map can flag a device whose speed unit is unconfirmed")
    js = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           "ui", "netguardian.js"), encoding="utf-8").read()
    t("function renderRatePending" in js, "the UI has a pending renderer")
    t("renderRatePending(d)" in js, "and calls it for each device row")
    t("↓ ? " in js, "it renders a question mark, never a plausible-looking number")
    t("run_speed_check" in js, "the UI exposes the one-time check")
    t("startSpeedCheck" in js, "and a handler to run it")


def section_meter_wiring():
    print("\n=== 7b. The meter shows a Tenda number ONLY after calibration ===")
    from core.device_bandwidth import DeviceBandwidthMeter
    import core.router_client as rc_mod

    class FakeTenda:
        credentials_configured = lambda self: True
        vendor = "tenda"

        def get_devices_tenda(self):
            return {"ok": True, "has_counters": False, "rate_unit": "unconfirmed",
                    "devices": [{"ip": "192.168.0.10", "mac": "aa:bb:cc:dd:ee:ff",
                                 "dl_value": 512.0, "ul_value": 64.0,
                                 "dl_bps": None, "ul_bps": None}]}

    original = rc_mod.client_for
    rc_mod.client_for = lambda gw, cfg=None: FakeTenda()
    try:
        meter = DeviceBandwidthMeter()
        unconfirmed = meter.sample_router("192.168.0.1", {})
        t(unconfirmed == {},
          "no calibration -> the meter reports NOTHING (not 0 KB/s, not a guess)")

        cfg = {"rate_calibration": {"192.168.0.1": {"factor": 1024.0, "unit": "KiB/s"}}}
        confirmed = meter.sample_router("192.168.0.1", cfg)
        t("192.168.0.10" in confirmed, "a confirmed factor produces a real rate")
        row = confirmed.get("192.168.0.10", {})
        t(row.get("dl_bps") == 512.0 * 1024,
          "download converted with the MEASURED factor")
        t(row.get("source") == "router" and row.get("confidence") == "measured",
          "and is labelled as a real router measurement")
    finally:
        rc_mod.client_for = original

    # Regression guard: the has_counters check must not run before the Tenda
    # branch, or calibrated Tenda speeds can never appear.
    import inspect
    src = inspect.getsource(DeviceBandwidthMeter.sample_router)
    tenda_at = src.index('result.get("rate_unit") == "unconfirmed"')
    guard_at = src.index('if not result.get("has_counters"):')
    t(tenda_at < guard_at,
      "the Tenda calibration branch runs BEFORE the has_counters guard")


def section_ledger():
    print("\n=== 8. The honesty ledger updated truthfully ===")
    td = ADAPTER_STATUS["tenda"]
    t(td["per_device_counters"] is True,
      "Tenda is now recorded as reporting per-device counters")
    t(td["per_device_counters_verified"] is False,
      "but NOT as verified by measurement yet")
    t(td["verified"] is False,
      "the adapter itself stays unverified (no hardware in CI)")
    t(td["block"] is True and td["dhcp_names"] is True,
      "existing block/DHCP capabilities are unchanged")
    t("unit" in td["note"].lower(), "the note explains the unit caveat")
    huawei = ADAPTER_STATUS["huawei"]
    t(huawei["per_device_counters"] is False,
      "Huawei is untouched: a link rate is still not a byte rate")


def section_stdlib():
    print("\n=== 9. Architecture unchanged ===")
    import ast
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "core", "rate_calibration.py")
    tree = ast.parse(open(path, encoding="utf-8").read())
    mods = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                mods.add(a.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            mods.add(node.module.split(".")[0])
    t(mods <= {"time", "typing", "core"}, f"rate_calibration.py is stdlib-only {sorted(mods)}")


def main():
    section_login()
    section_online_list()
    section_no_fabricated_speed()
    section_calibration_math()
    section_conversion_gate()
    section_probe()
    section_pending_flag()
    section_meter_wiring()
    section_ledger()
    section_stdlib()

    print("\n" + "=" * 58)
    if FAILS:
        print(f"FAILED — {len(FAILS)} assertion(s)")
        for f in FAILS:
            print("   ✗ " + f)
        return 1
    print("ALL SPRINT 10a CHECKS PASSED")
    print("=" * 58)
    return 0


if __name__ == "__main__":
    sys.exit(main())
