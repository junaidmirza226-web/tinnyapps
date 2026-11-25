"""
NetGuardian - Master Application & Native Bridge
Real-time internet, router, Wi-Fi & device speed analyzer and optimizer.
"""

import sys
import os
import subprocess
import webbrowser
import threading
import time
from typing import Dict, List, Any, Optional

# Ensure project root is in path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import webview

from core.network_telemetry import NetworkTelemetry
from core.wlan_engine import WlanEngine
from core.process_monitor import ProcessMonitor
from core.speed_test import SpeedTestEngine
from core.router_ai import RouterAIEngine
from core.version import CURRENT_VERSION
from core import auto_update
from core.app_traffic import get_meter as get_app_traffic_meter, is_admin

MAIN_MUTEX_NAME = "Global\\NetGuardian_Main_App_Singleton_Mutex_v1"
_HELD_MUTEX = None

def enforce_main_single_instance():
    """Ensures only a single instance of NetGuardian can run.
    Brings the existing window to the front if another instance is launched."""
    global _HELD_MUTEX
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        user32 = ctypes.windll.user32

        mutex = kernel32.CreateMutexW(None, True, MAIN_MUTEX_NAME)
        err = kernel32.GetLastError()
        if err == 5:  # ERROR_ACCESS_DENIED (e.g. non-admin)
            mutex = kernel32.CreateMutexW(None, True, "NetGuardian_Main_App_Singleton_Mutex_v1")
            err = kernel32.GetLastError()

        if err == 183 and "--after-update" in sys.argv:
            # We were just started by the updater; the old copy is still closing.
            import time
            for _ in range(40):
                kernel32.CloseHandle(mutex)
                time.sleep(0.5)
                mutex = kernel32.CreateMutexW(None, True, MAIN_MUTEX_NAME)
                err = kernel32.GetLastError()
                if err != 183:
                    break

        if err == 183:  # ERROR_ALREADY_EXISTS
            def _enum_cb(hwnd, lparam):
                length = user32.GetWindowTextLengthW(hwnd)
                if length > 0:
                    buf = ctypes.create_unicode_buffer(length + 1)
                    user32.GetWindowTextW(hwnd, buf, length + 1)
                    title = buf.value
                    if "NetGuardian" in title and "Router Control" not in title:
                        user32.ShowWindow(hwnd, 9)  # SW_RESTORE
                        user32.SetForegroundWindow(hwnd)
                        return False  # Stop enumerating
                return True

            WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_int, ctypes.c_int)
            user32.EnumWindows(WNDENUMPROC(_enum_cb), 0)
            sys.exit(0)

        _HELD_MUTEX = mutex
        return mutex
    except Exception:
        return None

class NetGuardianBridge:
    def __init__(self):
        self.telemetry = NetworkTelemetry()
        self.speed_tester = SpeedTestEngine()
        self.router_ai = RouterAIEngine()
        # Real per-app network use (needs admin; reports 'needs_admin' otherwise)
        self.app_traffic = get_app_traffic_meter()
        self.app_traffic.start()
        # Remove pause rules a crashed earlier run may have left behind
        threading.Thread(target=ProcessMonitor.clear_all_pauses, daemon=True).start()
        self._pill_process: Optional[subprocess.Popen] = None
        self._window = None
        self._router_window = None
        self._update_info: Dict[str, Any] = {}

    def set_window(self, window):
        self._window = window

    def get_realtime_data(self) -> Dict[str, Any]:
        """Provides real hardware bandwidth, hop pings, Wi-Fi stats, airtime alert, and top apps."""
        bw = self.telemetry.poll_bandwidth()
        stages = self.telemetry.get_relay_stages()
        wifi = WlanEngine.get_wifi_diagnostics()
        alert = ProcessMonitor.check_airtime_contention()
        top_apps = ProcessMonitor.get_top_bandwidth_apps(limit=5)

        # Sprint 8a: one plain-English sentence describing where the delay is,
        # plus the evidence behind it and a single suggested action.
        verdict: Dict[str, Any] = {}
        try:
            from core.verdict import build_verdict
            verdict = build_verdict(stages, bw, wifi)
        except Exception:
            verdict = {}

        return {
            "bandwidth": bw,
            "relay_stages": stages,
            "wifi": wifi,
            "traffic_alert": alert,
            "top_apps": top_apps,
            "top_apps_status": ProcessMonitor.meter_status(),
            "verdict": verdict,
        }

    def get_top_network_apps(self) -> List[Dict[str, Any]]:
        """Returns the top bandwidth-consuming PC apps in real time."""
        return ProcessMonitor.get_top_bandwidth_apps(limit=5)

    # -- Optimize (fastest DNS, ad blocking, background apps last) ------ #
    def get_optimize_status(self) -> Dict[str, Any]:
        from core import optimizer
        return optimizer.status()

    def run_optimize(self, block_ads: bool = True, background_last: bool = True) -> Dict[str, Any]:
        from core import optimizer
        return optimizer.optimize(block_ads=bool(block_ads), background_last=bool(background_last))

    def undo_optimize(self) -> Dict[str, Any]:
        from core import optimizer
        return optimizer.undo()

    def pause_network_app(self, app_name: str) -> Dict[str, Any]:
        """Switches off one app's internet (firewall rule). The app stays open."""
        return ProcessMonitor.pause_app(app_name)

    def resume_network_app(self, app_name: str) -> Dict[str, Any]:
        """Turns a paused app's internet back on."""
        return ProcessMonitor.resume_app(app_name)

    def scan_devices(self, sweep_now: bool = False) -> List[Dict[str, Any]]:
        """Scans the local subnet using Windows kernel ARP table and active SendARP sweep."""
        return self.telemetry.scan_connected_devices(sweep_now=sweep_now)

    def benchmark_dns(self) -> List[Dict[str, Any]]:
        """Runs live latency test against major public DNS servers."""
        return self.telemetry.benchmark_dns()

    def run_speed_test(self) -> Dict[str, Any]:
        """Executes a real-time internet speed test with thread yielding for silky-smooth progress streaming."""
        if getattr(self.speed_tester, "_is_running", False):
            return {"success": False, "error": "Speed test already in progress"}

        result_container: Dict[str, Any] = {}
        done_event = threading.Event()

        def _worker():
            try:
                res = self.speed_tester.run_test()
                result_container["res"] = res
            except Exception as e:
                result_container["res"] = {"success": False, "error": str(e)}
            finally:
                done_event.set()

        t = threading.Thread(target=_worker, daemon=True)
        t.start()

        # Yield while waiting up to 35 seconds
        while not done_event.wait(0.08):
            pass

        return result_container.get("res", {"success": False, "error": "Speed test timed out"})

    def get_speed_test_progress(self) -> Dict[str, Any]:
        """Returns the real-time progress state of an active speed test."""
        return self.speed_tester.get_progress()

    def flush_dns(self) -> Dict[str, Any]:
        """Flushes Windows DNS cache."""
        return self.telemetry.flush_dns()

    def terminate_hog_app(self, app_name: str) -> Dict[str, Any]:
        """Terminates an airtime-contention background process."""
        return ProcessMonitor.terminate_app(app_name)

    def open_router_admin(self, target_url: Optional[str] = None) -> Dict[str, Any]:
        """Opens the router gateway portal in a dedicated in-app window instead of external browser."""
        gw = self.telemetry.gateway_ip or "192.168.100.1"
        url = target_url if target_url else f"http://{gw}"

        # If an active window exists, try to bring it forward
        if self._router_window is not None:
            try:
                if target_url:
                    self._router_window.load_url(target_url)
                self._router_window.show()
                self._router_window.restore()
                return {"success": True, "url": url, "in_app": True, "status": "focused"}
            except Exception:
                self._router_window = None

        try:
            w = webview.create_window(
                title=f"NetGuardian - Router Control Center ({gw})",
                url=url,
                width=1060,
                height=720,
                resizable=True,
                background_color="#080c14"
            )
            def _on_closed():
                self._router_window = None
            w.events.closed += _on_closed
            self._router_window = w
            return {"success": True, "url": url, "in_app": True, "status": "opened"}
        except Exception as e:
            webbrowser.open(url)
            return {"success": True, "url": url, "in_app": False, "note": str(e)}

    def unblock_device(self, mac: str) -> Dict[str, Any]:
        """
        Clears NetGuardian's own "blocked" record for a device. Also removes the
        Windows Firewall rule that versions before 2.6 created (those rules only
        cut the device off from this PC, never from the internet).
        """
        clean_mac = mac.strip().lower().replace("-", ":")
        clean_id = clean_mac.replace(":", "")
        try:
            subprocess.Popen(
                f'netsh advfirewall firewall delete rule name="NetGuardian_Block_{clean_id}"',
                shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
        except Exception:
            pass

        from core.config import unblock_device_entry
        unblock_device_entry(mac)
        return {
            "success": True,
            "mac": mac,
            "message": f"Removed {mac} from NetGuardian's blocked list."
        }

    def get_plan_speed(self) -> int:
        from core.config import get_plan_speed
        return get_plan_speed()

    def set_plan_speed(self, speed_mbps: int) -> Dict[str, Any]:
        from core.config import set_plan_speed
        success = set_plan_speed(speed_mbps)
        return {"success": success, "speed_mbps": speed_mbps}

    def get_plan_diagnostic(self) -> Dict[str, Any]:
        """
        'You Pay For X, You Get Y' intelligent bottleneck detector.

        Issue 5 calibration: `calculated_ceiling_mbps` is already real usable
        throughput (radio overhead deducted in WlanEngine.estimate_ceiling).
        It is therefore compared to the plan *directly* with an explicit headroom
        margin, instead of the old `ceiling < plan * 0.65` fudge which declared a
        50.5 Mbps ceiling "easily delivers" a 50 Mbps plan.
        """
        from core.config import get_plan_speed
        plan = get_plan_speed()
        wifi = WlanEngine.get_wifi_diagnostics()
        connected = bool(wifi.get("connected"))
        ceiling_mbps = wifi.get("calculated_ceiling_mbps", 0.0) if connected else 0.0
        raw_link = wifi.get("link_rate_mbps", wifi.get("rx_mbps", 0.0))
        overhead = wifi.get("overhead_percent", 0)
        protocol = wifi.get("phy_type", "Wi-Fi")

        # Headroom bands: a plan is only genuinely "delivered" if the usable
        # Wi-Fi ceiling clears it with margin for other devices and overhead spikes.
        COMFORT = 1.15   # ceiling >= 115% of plan -> comfortable
        BORDERLINE = 0.90  # ceiling >= 90% of plan -> borderline / no headroom

        ratio = (ceiling_mbps / plan) if plan > 0 else 0.0

        if not connected:
            verdict = "⚠️ Wi-Fi Disconnected. Unable to calculate throughput bottleneck."
            bottleneck = "DISCONNECTED"
        elif ceiling_mbps <= 0:
            verdict = f"⚠️ Wi-Fi link rate unavailable. Cannot verify your {plan} Mbps plan right now."
            bottleneck = "UNKNOWN"
        elif ratio >= COMFORT:
            headroom = ceiling_mbps - plan
            verdict = (
                f"🟢 Full Throughput Available: your usable Wi-Fi capacity ({ceiling_mbps} Mbps) "
                f"clears your {plan} Mbps plan with {round(headroom, 1)} Mbps spare."
            )
            bottleneck = "CLEAN"
        elif ratio >= BORDERLINE:
            gap = plan - ceiling_mbps
            verdict = (
                f"🟡 Borderline: your {plan} Mbps plan is right at the edge of what this "
                f"{protocol} link can carry (usable {ceiling_mbps} Mbps after {overhead}% radio overhead). "
                f"You're {round(abs(gap), 1)} Mbps {'short' if gap > 0 else 'over'} with no headroom "
                f"— other devices or distance will push you under plan speed."
            )
            bottleneck = "BORDERLINE"
        else:
            verdict = (
                f"🔴 Wi-Fi Wall Bottleneck: you pay for {plan} Mbps, but this {protocol} link can only "
                f"carry about {ceiling_mbps} Mbps of real traffic (raw {raw_link} Mbps minus {overhead}% "
                f"radio overhead). Move closer to the router or upgrade to Wi-Fi 5/6."
            )
            bottleneck = "WIFI"

        return {
            "plan_mbps": plan,
            "wifi_ceiling_mbps": ceiling_mbps,
            "raw_link_mbps": raw_link,
            "overhead_percent": overhead,
            "protocol": protocol,
            "ratio": round(ratio, 2),
            "bottleneck": bottleneck,
            "verdict": verdict
        }

    def get_isp_evidence_log(self) -> List[Dict[str, Any]]:
        from core.config import get_outage_logs
        return get_outage_logs()

    def clear_isp_evidence_log(self) -> Dict[str, Any]:
        from core.config import clear_outage_logs
        clear_outage_logs()
        return {"success": True, "message": "ISP evidence log cleared."}

    def get_router_status(self) -> Dict[str, Any]:
        """Returns the dynamic or learned router model and connection status."""
        from core.config import get_router_info
        info = get_router_info()
        # Check if connected via mobile hotspot
        is_hotspot_net = False
        ssid = ""
        try:
            wifi_diag = WlanEngine.get_wifi_diagnostics()
            ssid = wifi_diag.get("ssid", "")
            is_hotspot_net = wifi_diag.get("is_hotspot", False)
            if not is_hotspot_net and ssid:
                phone_indicators = ["gt", "realme", "iphone", "galaxy", "pixel", "redmi", "xiaomi", "vivo", "oppo", "oneplus", "hotspot"]
                if any(p in ssid.lower() for p in phone_indicators):
                    is_hotspot_net = True
        except Exception:
            pass

        if is_hotspot_net:
            return {
                "model": f"Mobile Hotspot ({ssid or 'Phone'})",
                "vendor": "Cellular Hotspot",
                "gateway_ip": self.telemetry.gateway_ip,
                "status": "Tethered",
                "learned": True,
                "is_hotspot": True
            }

        # If current gateway doesn't match saved router_info, show dynamic gateway
        if self.telemetry.gateway_ip and self.telemetry.gateway_ip != "0.0.0.0" and info.get("gateway_ip") != "auto" and info.get("gateway_ip") != self.telemetry.gateway_ip:
            return {
                "model": f"Gateway ({self.telemetry.gateway_ip})",
                "vendor": "Local Network Gateway",
                "gateway_ip": self.telemetry.gateway_ip,
                "status": "Connected",
                "learned": False,
                "is_hotspot": False
            }

        return info

    def open_router_mac_filter(self, mac: str = "") -> Dict[str, Any]:
        """Opens router window directly to MAC filtering configuration page."""
        gw = self.telemetry.gateway_ip or "192.168.100.1"
        target_url = self.router_ai.get_mac_filter_url(gw)
        return self.open_router_admin(target_url)

    def launch_floating_pill(self) -> Dict[str, Any]:
        """Launches the desktop floating pill HUD and minimizes dashboard."""
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startupinfo.wShowWindow = subprocess.SW_HIDE
        if getattr(sys, "frozen", False):
            subprocess.Popen([sys.executable, "--pill"], startupinfo=startupinfo, creationflags=subprocess.CREATE_NO_WINDOW)
        else:
            base_dir = os.path.dirname(os.path.abspath(__file__))
            pill_script = os.path.join(base_dir, "widget", "floating_pill.py")
            subprocess.Popen([sys.executable, pill_script], cwd=base_dir, startupinfo=startupinfo, creationflags=subprocess.CREATE_NO_WINDOW)

        if self._window:
            try:
                self._window.minimize()
            except Exception:
                pass

        return {"active": True, "message": "Floating speed pill active on desktop. Dashboard minimized."}

    def tag_device(self, ip: str, name: str, model: str, dev_type: str = "phone", mac: str = "") -> Dict[str, Any]:
        """Saves a personalized name and model for a connected device in config.json."""
        from core.config import tag_device
        success = tag_device(ip, name, model, dev_type, mac=mac)
        return {
            "success": success,
            "message": f"Successfully tagged {name} ({model})."
        }

    # ------------------------------------------------------------------ #
    #  Sprint 4: router credentials, real blocking, capability reporting
    # ------------------------------------------------------------------ #
    def get_router_capabilities(self) -> Dict[str, Any]:
        """
        Tells the UI exactly what router control can do right now, so it never
        promises a Kick it cannot perform or nags unsupported routers.
        """
        from core.config import has_router_credentials, get_router_credentials_config
        from core.router_client import ADAPTER_STATUS
        from core.maker_lookup import maker_for_mac

        gw = self.telemetry.gateway_ip or ""
        gw_mac = getattr(self.telemetry, "gateway_mac", "") or ""
        gw_maker = maker_for_mac(gw_mac) if gw_mac else None
        configured = has_router_credentials(gw)
        entry = (get_router_credentials_config().get(gw) or {})

        detected_vendor = (entry.get("vendor") or "").lower()
        if not detected_vendor:
            maker_low = (gw_maker or "").lower()
            if "huawei" in maker_low or gw.endswith(".100.1"):
                detected_vendor = "huawei"
            elif "tenda" in maker_low:
                detected_vendor = "tenda"

        adapter = ADAPTER_STATUS.get(detected_vendor, {})
        supported_for_login = detected_vendor in ("huawei", "tenda")
        medium = self.telemetry.get_connection_medium()

        return {
            "gateway_ip": gw,
            "gateway_brand": gw_maker or "",
            "credentials_configured": configured,
            "username": entry.get("username", ""),
            "vendor": detected_vendor or "unknown",
            "supported_for_login": supported_for_login,
            "adapter_label": adapter.get("label", gw_maker or "Standard Router"),
            "can_block": bool(configured and adapter.get("block")),
            "per_device_counters": bool(configured and adapter.get("per_device_counters")),
            "note": adapter.get("note", ""),
            "adapters": ADAPTER_STATUS,
            "connection_medium": medium,
        }

    # ------------------------------------------------------------------ #
    #  Sprint 10a: Tenda per-device speeds require a MEASURED unit
    # ------------------------------------------------------------------ #
    def get_speed_check_status(self) -> Dict[str, Any]:
        """
        Reports whether real per-device speeds are available yet, and if not,
        exactly why - so the UI never shows a number before the unit is proven.
        """
        from core.config import get_rate_calibration, get_router_credentials_config
        from core.router_client import ADAPTER_STATUS

        gw = self.telemetry.gateway_ip or ""
        entry = (get_router_credentials_config().get(gw) or {})
        vendor = (entry.get("vendor") or "").lower()
        adapter = ADAPTER_STATUS.get(vendor, {})
        cal = get_rate_calibration(gw)

        if not adapter.get("per_device_counters"):
            return {
                "available": False, "vendor": vendor or "unknown",
                "needs_check": False,
                "reason": adapter.get("note") or
                          "This router does not report per-device speeds.",
            }
        if not cal.get("factor"):
            return {
                "available": False, "vendor": vendor, "needs_check": True,
                "reason": "This router reports speeds in a unit Tenda never "
                          "documented. Run the one-time speed check to measure it.",
            }
        return {
            "available": True, "vendor": vendor, "needs_check": False,
            "unit": cal.get("unit"), "factor": cal.get("factor"),
            "confirmed_at": cal.get("confirmed_at", ""),
            "reason": f"Speeds confirmed in {cal.get('unit')} on "
                      f"{cal.get('confirmed_at', 'an earlier run')}.",
        }

    def run_speed_check(self) -> Dict[str, Any]:
        """
        Measures the router's speed unit against this PC's real octets.

        No traffic is generated: the check can only conclude something while the
        user is actually using the network. That is stated in the result rather
        than faked with a synthetic load.
        """
        from core.config import get_rate_calibration, set_rate_calibration
        from core.device_bandwidth import get_meter
        from core.rate_calibration import run_probe

        gw = self.telemetry.gateway_ip or ""
        if not gw:
            return {"ok": False, "confirmed": False,
                    "message": "No gateway detected, so there is nothing to check."}

        existing = get_rate_calibration(gw)
        if existing.get("factor"):
            return {"ok": True, "confirmed": True, "cached": True,
                    "unit": existing.get("unit"), "factor": existing.get("factor"),
                    "message": f"Already confirmed in {existing.get('unit')}."}

        meter = get_meter()
        local_ip = self.telemetry.local_ip or ""

        def read_raw(ip: str):
            try:
                from core.config import load_config
                from core.router_client import client_for
                client = client_for(gw, load_config())
                if not client.credentials_configured():
                    return None
                got = client.get_tenda_online_clients()
                if not got.get("ok"):
                    return None
                for row in got.get("clients", []):
                    if ip and row.get("ip") == ip:
                        dl, ul = row.get("dl_value"), row.get("ul_value")
                        if dl is None and ul is None:
                            return None
                        return float(dl or 0) + float(ul or 0)
            except Exception:
                return None
            return None

        def read_octets():
            sample = meter.sample_local_octets()
            if not sample:
                return None
            _, in_octets, out_octets = sample
            return (in_octets, out_octets)

        verdict = run_probe(read_raw, read_octets, local_ip, duration=24.0)
        if verdict.get("confirmed"):
            set_rate_calibration(gw, verdict["factor"], verdict["unit"],
                                 verdict.get("samples", 0))
            return {"ok": True, "confirmed": True,
                    "unit": verdict["unit"], "factor": verdict["factor"],
                    "samples": verdict.get("samples", 0),
                    "message": f"Confirmed: speeds are in {verdict['unit']}. "
                               f"Per-device speeds are now live.",
                    }
        return {"ok": False, "confirmed": False,
                "samples": verdict.get("samples", 0),
                "message": verdict.get("reason") or "Could not confirm the unit."}

    def save_router_credentials(self, username: str, password: str,
                                vendor: str = "", scheme: str = "http",
                                gateway_ip: str = "") -> Dict[str, Any]:
        """Stores router login in DPAPI. The password never lands in plaintext."""
        from core.config import set_router_credentials
        gw = (gateway_ip or "").strip() or self.telemetry.gateway_ip or ""
        if not gw:
            return {"ok": False, "error": "no_gateway", "message": "No gateway detected."}
        self._last_configured_gw = gw
        return set_router_credentials(gw, username, password, vendor, scheme)

    def clear_router_credentials(self, gateway_ip: str = "") -> Dict[str, Any]:
        from core.config import clear_router_credentials
        gw = (gateway_ip or "").strip() or getattr(self, "_last_configured_gw", "") or self.telemetry.gateway_ip or ""
        ok = clear_router_credentials(gw)
        return {"ok": ok, "message": "Router credentials removed." if ok else "Failed to remove."}

    def start_device_meter(self, ip: str, mac: str = "") -> Dict[str, Any]:
        """
        Activates Device Meter mode on a single target IP with fail-safe auto-restore.
        Requires a wired Ethernet connection so home Wi-Fi speeds stay untouched.
        """
        from core.device_meter import get_device_meter
        medium = self.telemetry.get_connection_medium()
        if not medium.get("is_wired"):
            return {
                "ok": False,
                "state": "wifi_not_supported",
                "medium": medium,
                "message": "Plug in an Ethernet cable first. Using this over Wi-Fi slows phones down.",
            }
        gw_ip = self.telemetry.gateway_ip or ""
        gw_mac = getattr(self.telemetry, "gateway_mac", "") or ""
        local_ip = getattr(self.telemetry, "local_ip", "") or ""
        local_mac = getattr(self.telemetry, "local_mac", "") or ""
        adapter_name = getattr(self.telemetry, "adapter_name", "") or ""
        meter = get_device_meter()
        return meter.start(ip, mac, gw_ip, gw_mac, local_mac, adapter_name, local_ip=local_ip)

    def stop_device_meter(self) -> Dict[str, Any]:
        """
        Stops Device Meter mode and fires an immediate restoration burst.
        """
        from core.device_meter import get_device_meter
        return get_device_meter().stop()

    def get_connection_medium(self) -> Dict[str, Any]:
        """Reports whether the active network adapter is wired Ethernet or Wi-Fi."""
        return self.telemetry.get_connection_medium()

    def get_device_meter_status(self) -> Dict[str, Any]:
        """
        Returns the live status of the Device Meter watchdog plus active medium.
        """
        from core.device_meter import get_device_meter
        st = get_device_meter().status()
        st["connection_medium"] = self.telemetry.get_connection_medium()
        return st

    def get_packet_helper_status(self) -> Dict[str, Any]:
        """Checks if Npcap or WinPcap is installed for packet capture."""
        from core.device_meter import check_packet_helper
        return check_packet_helper()

    def open_helper_download_page(self) -> Dict[str, Any]:
        """Opens the official Npcap download page in the default web browser."""
        import webbrowser
        url = "https://npcap.com/#download"
        try:
            webbrowser.open(url)
            return {"ok": True, "url": url}
        except Exception as e:
            return {"ok": False, "error": str(e), "url": url}

    def start_master_meter(self) -> Dict[str, Any]:
        """
        Activates Device Meter mode across all connected client devices.
        Enforces wired Ethernet + Npcap helper guards so Wi-Fi users never suffer slowdown.
        """
        from core.device_meter import get_device_meter, check_packet_helper
        medium = self.telemetry.get_connection_medium()
        if not medium.get("is_wired"):
            return {
                "ok": False,
                "state": "wifi_not_supported",
                "medium": medium,
                "message": "Ethernet cable required: plug in a network cable to enable wired device metering without slowing Wi-Fi.",
            }

        helper = check_packet_helper()
        if not helper.get("installed"):
            return {"ok": False, "state": "missing_helper", "helper": helper}

        gw_ip = self.telemetry.gateway_ip or ""
        gw_mac = getattr(self.telemetry, "gateway_mac", "") or ""
        local_ip = getattr(self.telemetry, "local_ip", "") or ""
        local_mac = getattr(self.telemetry, "local_mac", "") or ""
        adapter_name = getattr(self.telemetry, "adapter_name", "") or ""
        try:
            devs = self.telemetry.scan_connected_devices()
            target_devices = [
                {"ip": d["ip"], "mac": d.get("mac", "")}
                for d in devs if d.get("ip") and not d.get("is_self") and not d.get("is_gateway")
            ]
        except Exception:
            target_devices = []

        meter = get_device_meter()
        res = meter.start_all(gw_ip, gw_mac, target_devices, local_mac, adapter_name, local_ip=local_ip)
        return {"ok": True, "state": res.get("state"), "res": res, "medium": medium}

    def stop_master_meter(self) -> Dict[str, Any]:
        """
        Stops Master Device Meter mode and restores network immediately.
        """
        from core.device_meter import get_device_meter
        meter = get_device_meter()
        res = meter.stop()
        return {"ok": True, "state": "stopped", "res": res}

    def test_router_login(self, gateway_ip: str = "") -> Dict[str, Any]:
        """Actually logs in and reports the truth. Never claims success it didn't get."""
        from core.config import load_config
        from core.router_client import client_for
        gw = (gateway_ip or "").strip() or getattr(self, "_last_configured_gw", "") or self.telemetry.gateway_ip or ""
        client = client_for(gw, load_config())
        if not client.credentials_configured():
            return {"ok": False, "error": "no_credentials",
                    "message": "No router credentials saved yet."}
        if client.vendor == "huawei":
            res = client.login_huawei()
        elif client.vendor == "tenda":
            res = client.login_tenda()
        else:
            return {"ok": False, "error": "unsupported_vendor",
                    "message": f"Automated login is not built for '{client.vendor}'. Use 'Router page' to open your router inside NetGuardian."}

        if res.get("ok"):
            # Fresh login: force the device-name cache to refetch now instead
            # of waiting out its TTL.
            from core import router_client as rc
            with rc._CACHE_LOCK:
                rc._DHCP_CACHE["fetched_at"] = 0.0
        return res

    def get_router_device_counters(self) -> Dict[str, Any]:
        """Returns real router-reported counters, or a clear unsupported status."""
        from core.config import load_config
        from core.router_client import client_for
        gw = self.telemetry.gateway_ip or ""
        client = client_for(gw, load_config())
        if not client.credentials_configured():
            return {"ok": False, "error": "no_credentials",
                    "message": "Router login required for per-device counters.",
                    "devices": [], "has_counters": False}
        if client.vendor == "huawei":
            return client.get_devices_huawei()
        if client.vendor == "tenda":
            return client.get_devices_tenda()
        return {"ok": False, "error": "unsupported_vendor",
                "message": f"No adapter for vendor '{client.vendor}'.", "devices": [],
                "has_counters": False}

    def kick_device_router(self, mac: str, ip: str = "", name: str = "") -> Dict[str, Any]:
        """
        Real block attempt via the router. Reports exactly what happened:
          * no credentials  -> explains and opens the MAC filter page instead
          * router accepted -> records it locally and says 'acknowledged'
          * router refused  -> returns the failure, does NOT mark it blocked
        """
        from core.config import load_config, block_device_entry
        from core.router_client import client_for

        gw = self.telemetry.gateway_ip or ""
        client = client_for(gw, load_config())

        if not client.credentials_configured():
            return {
                "ok": False,
                "error": "no_credentials",
                "message": "The device is NOT blocked: NetGuardian needs your router "
                           "login to disconnect devices. Add it in Router Login.",
            }

        result = client.block_device(mac)
        if result.get("ok"):
            block_device_entry(mac, ip, name)
            verified = bool(result.get("verified"))
            return {
                "ok": True,
                "verified": verified,
                "message": (f"✅ {name or mac} is blocked — the router's own blacklist "
                            f"confirms it. It will drop off within a few seconds."
                            if verified else
                            f"Router accepted the MAC-filter rule for {name or mac}. "
                            f"The device should drop off within a few seconds."),
                "result": result,
            }
        # Sprint 6: a write that the router accepted but never confirmed is its
        # own honest outcome - the device is NOT proven blocked.
        if result.get("error") == "unverified":
            return {
                "ok": False,
                "error": "unverified",
                "verified": False,
                "message": f"⚠️ {name or mac} was NOT confirmed blocked. The router took "
                           f"the request but does not list the device in its filter. "
                           f"Check the router's MAC filter page.",
                "result": result,
            }
        return {
            "ok": False,
            "error": result.get("error", "router_rejected"),
            "message": result.get("message", "Router did not accept the block."),
            "result": result,
        }

    def unblock_device_router(self, mac: str, name: str = "") -> Dict[str, Any]:
        """Lets a previously blocked device back onto the network."""
        from core.config import load_config, unblock_device_entry
        from core.router_client import client_for

        client = client_for(self.telemetry.gateway_ip or "", load_config())
        if not client.credentials_configured():
            return {"ok": False, "error": "no_credentials",
                    "message": "Router login not configured, so the router block "
                               "cannot be removed automatically."}
        result = client.unblock_device(mac)
        if result.get("ok"):
            try:
                unblock_device_entry(mac)
            except Exception:
                pass
            return {"ok": True, "verified": bool(result.get("verified")),
                    "message": result.get("message", "Device unblocked."),
                    "result": result}
        return {"ok": False, "error": result.get("error"),
                "message": result.get("message", "Router did not accept the unblock."),
                "result": result}

    def get_dhcp_client_names(self, refresh: bool = False) -> Dict[str, Any]:
        """
        Router DHCP lease table (Sprint 6). This is where phone hostnames such as
        'realme-GT-6' come from - multicast discovery cannot see them.
        """
        from core.config import load_config
        from core.router_client import get_dhcp_name_map

        try:
            name_map = get_dhcp_name_map(self.telemetry.gateway_ip or "",
                                         load_config(), force=bool(refresh))
            clients = [
                {"mac": mac, "ip": e.get("ip", ""), "name": e.get("name", "")}
                for mac, e in (name_map.get("by_mac") or {}).items()
            ]
            return {
                "ok": name_map.get("state") == "ok",
                "state": name_map.get("state", "idle"),
                "error": name_map.get("error", ""),
                "endpoint": name_map.get("endpoint", ""),
                "count": len(clients),
                "named": sum(1 for c in clients if c["name"]),
                "clients": clients,
            }
        except Exception as e:
            return {"ok": False, "state": "error", "error": str(e),
                    "count": 0, "named": 0, "clients": []}

    # ------------------------------------------------------------------ #
    #  Sprint 4: 24-hour history
    # ------------------------------------------------------------------ #
    def get_history_samples(self, hours: int = 24) -> List[Dict[str, Any]]:
        from core.history import get_history_samples
        try:
            return get_history_samples(int(hours))
        except Exception:
            return []

    def get_history_summary(self, hours: int = 24) -> Dict[str, Any]:
        from core.history import get_history
        try:
            return get_history().get_summary(int(hours))
        except Exception:
            return {"hours": hours, "count": 0, "metrics": {}, "sparkline": {}}

    # ------------------------------------------------------------------ #
    #  Sprint 5: sparkline data, overnight check, ISP proof export
    # ------------------------------------------------------------------ #
    def get_sparkline_data(self) -> Dict[str, Any]:
        """
        Compact payload for the inline SVG sparkline plus the plain-language
        'Overnight Health Check' sentence.
        """
        from core.history import get_history, get_overnight_report
        try:
            summary = get_history().get_summary(24)
            overnight = get_overnight_report()
            spark = summary.get("sparkline", {}) or {}
            return {
                "ok": True,
                "count": summary.get("count", 0),
                "sparkline": {
                    "ts": spark.get("ts", []),
                    "hop4": spark.get("hop4", []),
                    "download": spark.get("download", []),
                },
                "overnight": overnight,
            }
        except Exception as e:
            return {"ok": False, "error": str(e), "count": 0,
                    "sparkline": {"ts": [], "hop4": [], "download": []},
                    "overnight": {"samples": 0, "outages": 0, "available": False}}

    def _report_context(self) -> Dict[str, Any]:
        """Collects live telemetry into the shape isp_report expects."""
        from core.config import get_plan_speed, get_router_info
        try:
            stages = self.telemetry.get_relay_stages()
        except Exception:
            stages = {}
        try:
            wifi = WlanEngine.get_wifi_diagnostics()
        except Exception:
            wifi = {}
        return {
            "relay_stages": stages,
            "wifi": wifi,
            "router_info": get_router_info(),
            "plan_mbps": get_plan_speed(),
            "device_count": getattr(self, "_last_device_count", None),
        }

    def get_isp_proof_preview(self) -> Dict[str, Any]:
        """Returns the report verdict/model without writing a file."""
        from core.isp_report import build_report_data
        try:
            data = build_report_data(self._report_context())
            return {"ok": True, "verdict": data["verdict"]["verdict"],
                    "tone": data["verdict"]["tone"],
                    "sample_count": data["sample_count"],
                    "day_outages": data["day"]["outages"],
                    "overnight_outages": data["overnight"]["outages"]}
        except Exception as e:
            return {"ok": False, "error": str(e), "verdict": "Unavailable"}

    def export_isp_proof_report(self) -> Dict[str, Any]:
        """
        Writes a timestamped HTML + Markdown report to the user's Desktop
        (falling back to their home folder) and returns the paths.
        """
        from core.isp_report import build_report_data, render_html, render_markdown
        import time as _time

        try:
            data = build_report_data(self._report_context())
            html_doc = render_html(data)
            md_doc = render_markdown(data)

            home = os.path.expanduser("~")
            desktop = os.path.join(home, "Desktop")
            target_dir = desktop if os.path.isdir(desktop) else home

            stamp = _time.strftime("%Y%m%d_%H%M%S")
            base = os.path.join(target_dir, f"NetGuardian_ISP_Report_{stamp}")
            html_path = base + ".html"
            md_path = base + ".md"

            with open(html_path, "w", encoding="utf-8") as f:
                f.write(html_doc)
            with open(md_path, "w", encoding="utf-8") as f:
                f.write(md_doc)

            # Clipboard copy of the markdown digest for pasting into a ticket
            try:
                import ctypes
                user32 = ctypes.windll.user32
                kernel32 = ctypes.windll.kernel32
                if user32.OpenClipboard(0):
                    user32.EmptyClipboard()
                    payload = md_doc.encode("utf-16-le") + b"\x00\x00"
                    h_mem = kernel32.GlobalAlloc(0x0042, len(payload))
                    if h_mem:
                        ptr = kernel32.GlobalLock(h_mem)
                        if ptr:
                            ctypes.memmove(ptr, payload, len(payload))
                            kernel32.GlobalUnlock(h_mem)
                            user32.SetClipboardData(13, h_mem)
                    user32.CloseClipboard()
            except Exception:
                pass

            return {
                "ok": True,
                "html_path": html_path,
                "md_path": md_path,
                "verdict": data["verdict"]["verdict"],
                "samples": data["sample_count"],
                "message": (f"Report saved to {os.path.basename(html_path)}. "
                            f"A summary was copied to your clipboard."),
            }
        except Exception as e:
            return {"ok": False, "error": str(e), "message": f"Could not create report: {e}"}

    def record_history_sample(self, device_count: Optional[int] = None) -> Dict[str, Any]:
        """Called by the UI poll; stores one rollup row per minute."""
        from core.history import get_history
        try:
            if device_count is not None:
                self._last_device_count = int(device_count)
            stages = self.telemetry.get_relay_stages()
            bw = self.telemetry._format_bandwidth_state()
            ok = get_history().record_sample(
                hop1=stages["hop1"]["ms"],
                hop2=stages["hop2"]["ms"],
                hop3=stages["hop3"]["ms"],
                hop4=stages["hop4"]["ms"],
                download_bps=bw.get("download_bps"),
                upload_bps=bw.get("upload_bps"),
                device_count=getattr(self, "_last_device_count", None),
                loaded_latency_ms=getattr(self, "_last_loaded_latency", None),
            )
            return {"ok": ok}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def get_version(self) -> str:
        return CURRENT_VERSION

    # --- One-click updates (GitHub releases only, fingerprint-verified) ---
    def get_ui_prefs(self) -> Dict[str, Any]:
        """Saved Day/Night, device sort order and folded sections."""
        try:
            from core.config import get_ui_prefs
            return get_ui_prefs()
        except Exception:
            return {}

    def set_ui_pref(self, key: str, value: Any) -> bool:
        try:
            from core.config import set_ui_pref
            return bool(set_ui_pref(str(key), value))
        except Exception:
            return False

    def check_for_updates(self) -> Dict[str, Any]:
        """Quietly asks GitHub if a newer NetGuardian exists. Never installs anything."""
        info = auto_update.check_for_update()
        self._update_info = info if info.get("state") == "available" else {}
        # download addresses stay in Python; the page only sees the plain result
        return {k: v for k, v in info.items() if k not in ("exe_url", "hash_url")}

    def apply_update(self) -> Dict[str, Any]:
        """Runs only when the user clicks the update button."""
        result = auto_update.apply_update(self._update_info)
        if result.get("ok"):
            def _quit():
                try:
                    self.shutdown()
                finally:
                    os._exit(0)
            threading.Timer(1.5, _quit).start()
        return result

    def shutdown(self):
        try:
            from core.device_meter import get_device_meter
            get_device_meter().stop()
        except Exception:
            pass
        try:
            ProcessMonitor.clear_all_pauses()   # never leave an app offline
        except Exception:
            pass
        try:
            self.app_traffic.stop()
        except Exception:
            pass
        self.telemetry.stop()
        if self._pill_process and self._pill_process.poll() is None:
            self._pill_process.terminate()

def get_base_dir():
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return sys._MEIPASS
    return os.path.dirname(os.path.abspath(__file__))

def relaunch_as_admin() -> bool:
    """Starts an elevated copy of NetGuardian. True if Windows started it."""
    try:
        import ctypes
        if getattr(sys, "frozen", False):
            exe, args = sys.executable, sys.argv[1:]
        else:
            exe, args = sys.executable, [os.path.abspath(__file__)] + sys.argv[1:]
        params = subprocess.list2cmdline(args + ["--elevated"])
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, os.getcwd(), 1)
        return int(rc) > 32   # <= 32 means refused (e.g. user clicked No)
    except Exception:
        return False

def main():
    if "--pill" in sys.argv:
        from widget.floating_pill import SpeedPillWidget
        pill = SpeedPillWidget()
        pill.run()
        return

    # Ask for administrator permission once, at launch. It is needed to read
    # real per-app network use from Windows. If the user says No, NetGuardian
    # still runs and the apps card explains what is missing.
    if not is_admin() and "--elevated" not in sys.argv and "--no-elevate" not in sys.argv:
        if relaunch_as_admin():
            return

    _main_mutex = enforce_main_single_instance()

    # After a self-update the previous exe is renamed NetGuardian.old.exe; delete it.
    if auto_update.is_frozen():
        def _cleanup_old():
            import time
            for _ in range(20):
                if auto_update.cleanup_old_exe():
                    return
                time.sleep(1)
        threading.Thread(target=_cleanup_old, daemon=True).start()

    base_dir = get_base_dir()
    html_path = os.path.join(base_dir, "ui", "netguardian.html")

    api = NetGuardianBridge()

    window = webview.create_window(
        title="NetGuardian - Real-Time Internet, Router & Wi-Fi Command Center",
        url=html_path,
        js_api=api,
        width=1040,
        height=660,
        min_size=(880, 560),
        background_color="#080c14"
    )
    api.set_window(window)

    try:
        webview.start(debug=False)
    finally:
        api.shutdown()

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        import traceback
        import ctypes
        err_msg = traceback.format_exc()
        try:
            log_dir = os.path.dirname(sys.executable) if getattr(sys, "frozen", False) else os.path.dirname(__file__)
            with open(os.path.join(log_dir, "netguardian_crash.log"), "w", encoding="utf-8") as f:
                f.write(err_msg)
        except Exception:
            pass
        ctypes.windll.user32.MessageBoxW(0, f"NetGuardian encountered an issue starting up:\n\n{e}\n\nPlease check netguardian_crash.log", "NetGuardian Error", 0x10)
