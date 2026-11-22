"""
NetGuardian - In-App Auto-Update Engine
Provides seamless in-app version checking, staging, and self-replacement on restart.
Ensures the user never has to run installers, terminal commands, or batch scripts manually.
"""

import os
import sys
import time
import subprocess
from typing import Dict, Any, Optional

CURRENT_VERSION = "2.1.0"

def find_workspace_dist_exe() -> Optional[str]:
    """Resolves the candidate updated executable from the workspace dist folder."""
    candidates = [
        r"c:\Users\junai\tinnyapps\dist\NetGuardian.exe",
        os.path.join(os.environ.get("USERPROFILE", ""), "tinnyapps", "dist", "NetGuardian.exe"),
    ]
    # If running from source python
    try:
        source_base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        candidates.append(os.path.join(source_base, "dist", "NetGuardian.exe"))
    except Exception:
        pass

    for path in candidates:
        if path and os.path.exists(path) and os.path.isfile(path):
            return os.path.abspath(path)
    return None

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
        1. Compares running executable with the latest workspace dist build.
        2. Detects if a newer or upgraded build is ready to install seamlessly.
        """
        workspace_dist_exe = find_workspace_dist_exe()
        running_exe = sys.executable if getattr(sys, "frozen", False) else ""

        if workspace_dist_exe and os.path.exists(workspace_dist_exe):
            # If running from installed location or separate path
            if running_exe and os.path.abspath(running_exe).lower() != os.path.abspath(workspace_dist_exe).lower():
                try:
                    ws_mtime = os.path.getmtime(workspace_dist_exe)
                    run_mtime = os.path.getmtime(running_exe)
                    ws_size = os.path.getsize(workspace_dist_exe)
                    run_size = os.path.getsize(running_exe)

                    # Update if workspace build is newer or has different size
                    if ws_mtime > run_mtime + 2.0 or ws_size != run_size:
                        return {
                            "has_update": True,
                            "current_version": self.current_version,
                            "latest_version": f"v{self.current_version}",
                            "source": "local_build",
                            "staged_path": workspace_dist_exe,
                            "message": f"NetGuardian v{self.current_version} is ready with hotspot gateway detection, calibrated Wi-Fi airtime headroom, and live UI updates."
                        }
                except Exception:
                    pass
            elif not running_exe:
                # Running from source python, check against installed exe
                if os.path.exists(self.installed_exe):
                    try:
                        if os.path.getmtime(workspace_dist_exe) > os.path.getmtime(self.installed_exe) + 2.0:
                            return {
                                "has_update": True,
                                "current_version": self.current_version,
                                "latest_version": f"v{self.current_version}",
                                "source": "local_build",
                                "staged_path": workspace_dist_exe,
                                "message": f"New NetGuardian v{self.current_version} build ready to install seamlessly."
                            }
                    except Exception:
                        pass

        return {
            "has_update": False,
            "current_version": self.current_version,
            "latest_version": f"v{self.current_version}",
            "message": f"NetGuardian v{self.current_version} is up to date."
        }

    def apply_update_and_restart(self, source_exe_path: Optional[str] = None) -> Dict[str, Any]:
        """
        Applies update seamlessly:
        1. Copies new executable to a temporary staging path.
        2. Spawns an invisible detached PowerShell updater helper.
        3. Helper waits for current NetGuardian process to exit, swaps the binary, and relaunches.
        """
        src = source_exe_path
        if not src or not os.path.exists(src):
            src = find_workspace_dist_exe()

        if not src or not os.path.exists(src):
            return {
                "success": False,
                "error": "No update package available to install."
            }

        running_exe = sys.executable if getattr(sys, "frozen", False) else self.installed_exe
        target_exe = running_exe if running_exe else self.installed_exe
        installed_exe = self.installed_exe

        # Stage in temp directory
        temp_dir = os.environ.get("TEMP", os.path.dirname(target_exe) if target_exe else "C:\\Temp")
        staged_exe = os.path.join(temp_dir, f"NetGuardian_update_{int(time.time())}.exe")

        try:
            with open(src, "rb") as fsrc, open(staged_exe, "wb") as fdst:
                fdst.write(fsrc.read())
        except Exception as e:
            return {"success": False, "error": f"Failed to stage update: {e}"}

        current_pid = os.getpid()

        # Decide which exe to launch after update
        launch_target = target_exe if target_exe else installed_exe

        # Escape single quotes for PowerShell
        esc_staged = staged_exe.replace("'", "''")
        esc_target = target_exe.replace("'", "''") if target_exe else ""
        esc_installed = installed_exe.replace("'", "''") if installed_exe else ""
        esc_launch = launch_target.replace("'", "''")

        # Build silent detached PowerShell self-replacer script
        ps_command = (
            f"Start-Sleep -Milliseconds 800; "
            f"Wait-Process -Id {current_pid} -Timeout 10 -ErrorAction SilentlyContinue; "
            f"Stop-Process -Name 'NetGuardian' -Force -ErrorAction SilentlyContinue; "
            f"if (Test-Path '{esc_staged}') {{ "
            f"  if ('{esc_target}') {{ Copy-Item '{esc_staged}' '{esc_target}' -Force -ErrorAction SilentlyContinue }}; "
            f"  if ('{esc_installed}' -and ('{esc_installed}' -ne '{esc_target}')) {{ "
            f"    New-Item -ItemType Directory -Path (Split-Path '{esc_installed}') -Force -ErrorAction SilentlyContinue; "
            f"    Copy-Item '{esc_staged}' '{esc_installed}' -Force -ErrorAction SilentlyContinue "
            f"  }}; "
            f"  Remove-Item '{esc_staged}' -Force -ErrorAction SilentlyContinue "
            f"}}; "
            f"Start-Process '{esc_launch}'"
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
