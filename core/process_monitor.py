"""
NetGuardian Process & Airtime Contention Monitor
Identifies local background processes holding active internet sockets
or consuming wireless airtime on half-duplex Wi-Fi.
"""

import subprocess
import os
import signal
from typing import Dict, List, Any, Optional

STREAMING_AND_HOG_APPS = [
    "nectar",
    "nectarlink",
    "phoneexperiencehost",
    "phonelink",
    "steam",
    "epicgameslauncher",
    "torrent",
    "bittorrent",
    "qbittorrent",
    "discord",
    "spotify"
]

class ProcessMonitor:
    @staticmethod
    def get_active_network_apps() -> List[Dict[str, Any]]:
        """Scans all processes with active ESTABLISHED internet connections."""
        pids = set()
        try:
            net_res = subprocess.run(
                ["netstat", "-ano"],
                capture_output=True,
                text=True,
                timeout=4
            )
            for line in net_res.stdout.splitlines():
                if "ESTABLISHED" in line:
                    parts = line.strip().split()
                    if len(parts) >= 5:
                        pids.add(parts[-1])
        except Exception:
            return []

        if not pids:
            return []

        # Map PIDs to Process Names via tasklist
        apps_map: Dict[str, Dict[str, Any]] = {}
        try:
            t_res = subprocess.run(
                ["tasklist", "/fo", "csv", "/nh"],
                capture_output=True,
                text=True,
                timeout=4
            )
            for line in t_res.stdout.splitlines():
                clean_line = line.strip().replace('"', '')
                parts = clean_line.split(",")
                if len(parts) >= 2:
                    pname = parts[0]
                    pid = parts[1]
                    if pid in pids:
                        if pname not in apps_map:
                            apps_map[pname] = {
                                "name": pname,
                                "pids": [pid],
                                "connections": 1,
                                "is_potential_hog": any(h in pname.lower() for h in STREAMING_AND_HOG_APPS)
                            }
                        else:
                            apps_map[pname]["connections"] += 1
                            if pid not in apps_map[pname]["pids"]:
                                apps_map[pname]["pids"].append(pid)
        except Exception:
            pass

        results = list(apps_map.values())
        results.sort(key=lambda x: (x["is_potential_hog"], x["connections"]), reverse=True)
        return results

    @staticmethod
    def check_airtime_contention() -> Optional[Dict[str, Any]]:
        """Checks if a known screen streaming or heavy download app is active."""
        apps = ProcessMonitor.get_active_network_apps()
        for app in apps:
            if app.get("is_potential_hog"):
                return {
                    "alert": True,
                    "app_name": app["name"],
                    "pids": app["pids"],
                    "connections": app["connections"],
                    "message": f"{app['name']} is holding {app['connections']} active network connections, potentially consuming half-duplex Wi-Fi airtime."
                }
        return None

    @staticmethod
    def terminate_app(app_name_or_pid: str) -> Dict[str, Any]:
        """Gracefully closes or terminates the specified process."""
        try:
            if app_name_or_pid.isdigit():
                cmd = ["taskkill", "/pid", app_name_or_pid, "/f"]
            else:
                cmd = ["taskkill", "/im", app_name_or_pid, "/f"]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            success = res.returncode == 0
            return {
                "success": success,
                "message": f"Successfully closed {app_name_or_pid}." if success else res.stderr
            }
        except Exception as e:
            return {"success": False, "message": str(e)}
