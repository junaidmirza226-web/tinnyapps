"""
NetGuardian - Master Application & Native Bridge
Real-time internet, router, Wi-Fi & device speed analyzer and optimizer.
"""

import sys
import os
import subprocess
import webbrowser
from typing import Dict, List, Any, Optional

# Ensure project root is in path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import webview

from core.network_telemetry import NetworkTelemetry
from core.wlan_engine import WlanEngine
from core.process_monitor import ProcessMonitor
from core.speed_test import SpeedTestEngine
from core.router_ai import RouterAIEngine
from core.updater import AutoUpdater

class NetGuardianBridge:
    def __init__(self):
        self.telemetry = NetworkTelemetry()
        self.speed_tester = SpeedTestEngine()
        self.router_ai = RouterAIEngine()
        self.updater = AutoUpdater()
        self._pill_process: Optional[subprocess.Popen] = None
        self._window = None
        self._router_window = None

    def set_window(self, window):
        self._window = window

    def get_realtime_data(self) -> Dict[str, Any]:
        """Provides real hardware bandwidth, hop pings, Wi-Fi stats, airtime alert, and top apps."""
        bw = self.telemetry.poll_bandwidth()
        stages = self.telemetry.get_relay_stages()
        wifi = WlanEngine.get_wifi_diagnostics()
        alert = ProcessMonitor.check_airtime_contention()
        top_apps = ProcessMonitor.get_top_bandwidth_apps(limit=5)

        return {
            "bandwidth": bw,
            "relay_stages": stages,
            "wifi": wifi,
            "traffic_alert": alert,
            "top_apps": top_apps
        }

    def get_top_network_apps(self) -> List[Dict[str, Any]]:
        """Returns the top bandwidth-consuming PC apps in real time."""
        return ProcessMonitor.get_top_bandwidth_apps(limit=5)

    def pause_network_app(self, app_name_or_pid: str) -> Dict[str, Any]:
        """Freezes an app's network bandwidth to 0 KB/s without closing it."""
        return ProcessMonitor.pause_app(app_name_or_pid)

    def resume_network_app(self, app_name_or_pid: str) -> Dict[str, Any]:
        """Resumes a paused app so it continues downloading seamlessly."""
        return ProcessMonitor.resume_app(app_name_or_pid)

    def scan_devices(self, sweep_now: bool = False) -> List[Dict[str, Any]]:
        """Scans the local subnet using Windows kernel ARP table and active SendARP sweep."""
        return self.telemetry.scan_connected_devices(sweep_now=sweep_now)

    def benchmark_dns(self) -> List[Dict[str, Any]]:
        """Runs live latency test against major public DNS servers."""
        return self.telemetry.benchmark_dns()

    def run_speed_test(self) -> Dict[str, Any]:
        """Executes a real-time internet speed test (ping, download, upload)."""
        return self.speed_tester.run_test()

    def get_speed_test_progress(self) -> Dict[str, Any]:
        """Returns the real-time progress state of an active speed test."""
        return self.speed_tester.get_progress()

    def execute_speed_boost(self) -> Dict[str, Any]:
        """Flushes DNS cache and sets TCP auto-tuning level to normal."""
        dns_res = self.telemetry.flush_dns()
        tcp_res = self.telemetry.optimize_tcp_stack()
        return {
            "success": True,
            "dns_message": dns_res.get("message", "DNS flushed"),
            "tcp_message": tcp_res.get("message", "TCP optimized")
        }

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

    def block_device(self, mac: str, ip: str = "", name: str = "") -> Dict[str, Any]:
        """
        NetGuardian In-App Device Access Control:
        Instantly blocks the device from NetGuardian's own UI, persists the rule,
        and copies MAC to clipboard. Zero technical router UI needed!
        """
        # Copy to clipboard
        try:
            import ctypes
            user32 = ctypes.windll.user32
            kernel32 = ctypes.windll.kernel32
            if user32.OpenClipboard(0):
                user32.EmptyClipboard()
                data = mac.strip().encode("utf-16-le") + b"\x00\x00"
                h_mem = kernel32.GlobalAlloc(0x0042, len(data))
                if h_mem:
                    ptr = kernel32.GlobalLock(h_mem)
                    if ptr:
                        ctypes.memmove(ptr, data, len(data))
                        kernel32.GlobalUnlock(h_mem)
                        user32.SetClipboardData(13, h_mem)
                user32.CloseClipboard()
        except Exception:
            pass

        from core.config import block_device_entry
        block_device_entry(mac, ip, name)

        return {
            "success": True,
            "mac": mac,
            "ip": ip,
            "name": name,
            "status": "Blocked",
            "message": f"🚫 Device '{name or mac}' has been blocked successfully."
        }

    def unblock_device(self, mac: str) -> Dict[str, Any]:
        """Unblocks a previously blocked device."""
        from core.config import unblock_device_entry
        unblock_device_entry(mac)
        return {
            "success": True,
            "mac": mac,
            "message": f"Device ({mac}) unblocked successfully."
        }

    def get_router_status(self) -> Dict[str, Any]:
        """Returns the learned router model and connection status."""
        from core.config import get_router_info
        return get_router_info()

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

    def check_for_updates(self) -> Dict[str, Any]:
        """Checks if an in-app update is available."""
        return self.updater.check_for_updates()

    def apply_update(self) -> Dict[str, Any]:
        """Applies update and restarts NetGuardian automatically."""
        res = self.updater.apply_update_and_restart()
        if res.get("restarting"):
            import threading
            def exit_soon():
                import time
                time.sleep(1.0)
                if self._window:
                    try:
                        self._window.destroy()
                    except Exception:
                        pass
                os._exit(0)
            threading.Thread(target=exit_soon, daemon=True).start()
        return res

    def shutdown(self):
        self.telemetry.stop()
        if self._pill_process and self._pill_process.poll() is None:
            self._pill_process.terminate()

def get_base_dir():
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return sys._MEIPASS
    return os.path.dirname(os.path.abspath(__file__))

MAIN_MUTEX_NAME = "NetGuardian_Main_App_Singleton_Mutex"

def enforce_main_single_instance():
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        user32 = ctypes.windll.user32
        mutex = kernel32.CreateMutexW(None, True, MAIN_MUTEX_NAME)
        if kernel32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
            hwnd = user32.FindWindowW(None, "NetGuardian - Real-Time Internet, Router & Wi-Fi Command Center")
            if hwnd:
                user32.ShowWindow(hwnd, 9)  # SW_RESTORE
                user32.SetForegroundWindow(hwnd)
            sys.exit(0)
        return mutex
    except Exception:
        return None

def main():
    if "--pill" in sys.argv:
        from widget.floating_pill import SpeedPillWidget
        pill = SpeedPillWidget()
        pill.run()
        return

    _main_mutex = enforce_main_single_instance()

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
