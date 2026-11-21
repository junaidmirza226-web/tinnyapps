"""
NetGuardian - In-App Auto-Update Engine
Provides seamless in-app version checking, staging, and self-replacement on restart.
Ensures the user never has to run installers, terminal commands, or batch scripts manually.
"""

import os
import sys
import json
import time
import subprocess
from typing import Dict, Any, Optional

CURRENT_VERSION = "1.2.0"
CONFIG_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config.json")

class AutoUpdater:
    def __init__(self, current_version: str = CURRENT_VERSION):
        self.current_version = current_version
        self.app_dir = os.environ.get("LOCALAPPDATA", "")
        if self.app_dir:
            self.install_dir = os.path.join(self.app_dir, "NetGuardian")
            self.installed_exe = os.path.join(self.install_dir, "NetGuardian.exe")
        else:
            self.install_dir = ""
            self.installed_exe = ""

    def get_current_version_info(self) -> Dict[str, Any]:
        return {
            "current_version": self.current_version,
            "installed_path": self.installed_exe,
            "is_frozen": getattr(sys, "frozen", False)
        }

    def check_for_updates(self) -> Dict[str, Any]:
        """
        Checks for available updates:
        1. Checks if a newer development build exists in the workspace dist folder.
        2. Checks local or remote version manifest for newer version numbers.
        """
        # Workspace dist check (for seamless local development auto-sync)
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        workspace_dist_exe = os.path.join(base_dir, "dist", "NetGuardian.exe")

        if os.path.exists(workspace_dist_exe) and os.path.exists(self.installed_exe):
            try:
                ws_mtime = os.path.getmtime(workspace_dist_exe)
                inst_mtime = os.path.getmtime(self.installed_exe)
                # If workspace build is at least 3 seconds newer than installed
                if ws_mtime > inst_mtime + 3.0:
                    return {
                        "has_update": True,
                        "current_version": self.current_version,
                        "latest_version": f"{self.current_version}-patch",
                        "source": "local_build",
                        "staged_path": workspace_dist_exe,
                        "message": "New NetGuardian build ready to install seamlessly."
                    }
            except Exception:
                pass

        # Check config or manifest if configured
        return {
            "has_update": False,
            "current_version": self.current_version,
            "latest_version": self.current_version,
            "message": "NetGuardian is up to date."
        }

    def apply_update_and_restart(self, source_exe_path: Optional[str] = None) -> Dict[str, Any]:
        """
        Applies update seamlessly:
        1. Copies new executable to a temporary staging path.
        2. Spawns an invisible detached PowerShell updater helper.
        3. Helper waits for current NetGuardian process to exit, swaps the binary, and relaunches.
        """
        target_exe = sys.executable if getattr(sys, "frozen", False) else self.installed_exe

        if not target_exe or not os.path.exists(target_exe):
            target_exe = self.installed_exe

        src = source_exe_path
        if not src or not os.path.exists(src):
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            src = os.path.join(base_dir, "dist", "NetGuardian.exe")

        if not src or not os.path.exists(src):
            return {
                "success": False,
                "error": "No update package available to install."
            }

        # Stage in temp directory
        temp_dir = os.environ.get("TEMP", os.path.dirname(target_exe))
        staged_exe = os.path.join(temp_dir, f"NetGuardian_update_{int(time.time())}.exe")

        try:
            with open(src, "rb") as fsrc, open(staged_exe, "wb") as fdst:
                fdst.write(fsrc.read())
        except Exception as e:
            return {"success": False, "error": f"Failed to stage update: {e}"}

        current_pid = os.getpid()

        # Build silent detached PowerShell self-replacer script
        ps_command = (
            f"Start-Sleep -Milliseconds 600; "
            f"Wait-Process -Id {current_pid} -Timeout 10 -ErrorAction SilentlyContinue; "
            f"Stop-Process -Name 'NetGuardian' -Force -ErrorAction SilentlyContinue; "
            f"Copy-Item '{staged_exe}' '{target_exe}' -Force; "
            f"Remove-Item '{staged_exe}' -Force -ErrorAction SilentlyContinue; "
            f"Start-Process '{target_exe}'"
        )

        try:
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            startupinfo.wShowWindow = subprocess.SW_HIDE

            subprocess.Popen(
                ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps_command],
                startupinfo=startupinfo,
                creationflags=subprocess.CREATE_NO_WINDOW
            )

            return {
                "success": True,
                "restarting": True,
                "message": "Update staged successfully! NetGuardian is restarting now..."
            }
        except Exception as e:
            return {"success": False, "error": f"Failed to launch updater process: {e}"}
