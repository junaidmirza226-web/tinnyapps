"""
NetGuardian Floating Desktop Speed Pill (Mini HUD)
Lightweight, frameless, translucent, draggable pill widget for Windows.
Displays live hardware throughput and latency ping directly on the desktop.

Features:
- Single-Instance Guard (Win32 Mutex): Exactly 1 pill allowed to exist.
- Shared Telemetry Hub: Reads the exact same microsecond byte buffer as the main dashboard.
- Smart Auto-Docking: Automatically hides when the main NetGuardian window is open,
  and reappears on the desktop when the dashboard is minimized or closed.
"""

import sys
import os
import time
import subprocess
import ctypes
from ctypes import wintypes
import tkinter as tk
from tkinter import font as tkfont
from typing import Optional

# Ensure project root is in path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.config import load_config, save_config
from core.network_telemetry import NetworkTelemetry, SharedTelemetryHub

kernel32 = ctypes.windll.kernel32
user32 = ctypes.windll.user32
ERROR_ALREADY_EXISTS = 183

class SpeedPillWidget:
    def __init__(self, root: Optional[tk.Tk] = None):
        # 1. Enforce Win32 Singleton Mutex (Zero Duplicate Pills)
        self._mutex = kernel32.CreateMutexW(None, True, "NetGuardian_SpeedPill_Singleton_Mutex")
        if kernel32.GetLastError() == ERROR_ALREADY_EXISTS:
            print("[NetGuardian] Speed pill instance is already running.")
            sys.exit(0)

        if root is None:
            self.root = tk.Tk()
            self._own_root = True
        else:
            self.root = tk.Toplevel(root)
            self._own_root = False

        self.telemetry = NetworkTelemetry()
        self.config = load_config()

        self._drag_x = 0
        self._drag_y = 0
        self._is_hidden = False

        self._init_window()
        self._build_ui()
        self._bind_events()
        self._schedule_poll()

    def _init_window(self):
        self.root.title("NetGuardian Speed Pill")
        self.root.overrideredirect(True)
        self.root.attributes("-topmost", True)
        self.root.attributes("-alpha", self.config.get("widget", {}).get("opacity", 0.92))

        pos_x = self.config.get("widget", {}).get("pos_x", 120)
        pos_y = self.config.get("widget", {}).get("pos_y", 80)
        self.root.geometry(f"250x42+{pos_x}+{pos_y}")
        self.root.configure(bg="#0b0f19")

    def _build_ui(self):
        # Subtle outer glowing border
        self.border_frame = tk.Frame(self.root, bg="#1e293b", bd=1)
        self.border_frame.pack(fill=tk.BOTH, expand=True)

        # Inner dark glass container
        self.container = tk.Frame(self.border_frame, bg="#0b0f19", padx=8, pady=4)
        self.container.pack(fill=tk.BOTH, expand=True, padx=1, pady=1)

        bold_font = tkfont.Font(family="Segoe UI", size=9, weight="bold")
        small_font = tkfont.Font(family="Segoe UI", size=8)

        # Download indicator
        self.dl_icon = tk.Label(self.container, text="↓", fg="#10b981", bg="#0b0f19", font=bold_font)
        self.dl_icon.pack(side=tk.LEFT, padx=(2, 2))
        self.dl_text = tk.Label(self.container, text="0.0 KB/s", fg="#f8fafc", bg="#0b0f19", font=bold_font)
        self.dl_text.pack(side=tk.LEFT, padx=(0, 8))

        # Upload indicator
        self.ul_icon = tk.Label(self.container, text="↑", fg="#06b6d4", bg="#0b0f19", font=bold_font)
        self.ul_icon.pack(side=tk.LEFT, padx=(0, 2))
        self.ul_text = tk.Label(self.container, text="0.0 KB/s", fg="#cbd5e1", bg="#0b0f19", font=bold_font)
        self.ul_text.pack(side=tk.LEFT, padx=(0, 8))

        # Latency ping indicator
        self.ping_icon = tk.Label(self.container, text="⚡", fg="#eab308", bg="#0b0f19", font=small_font)
        self.ping_icon.pack(side=tk.LEFT, padx=(0, 2))
        self.ping_text = tk.Label(self.container, text="--ms", fg="#94a3b8", bg="#0b0f19", font=small_font)
        self.ping_text.pack(side=tk.LEFT, padx=(0, 2))

        # Right-click context menu
        self.menu = tk.Menu(self.root, tearoff=0, bg="#1e293b", fg="#f1f5f9", activebackground="#0284c7")
        self.menu.add_command(label="📡 Open NetGuardian Command Center", command=self._launch_dashboard)
        self.menu.add_command(label="⚡ 1-Click Speed Boost", command=self._quick_boost)
        self.menu.add_command(label="🧹 Flush DNS Cache", command=self._flush_dns)
        self.menu.add_command(label="📌 Reset Position", command=self._reset_pos)
        self.menu.add_separator()
        self.menu.add_command(label="❌ Close Pill", command=self.close)

    def _bind_events(self):
        widgets = [self.root, self.border_frame, self.container, self.dl_icon, self.dl_text, self.ul_icon, self.ul_text, self.ping_icon, self.ping_text]
        for w in widgets:
            w.bind("<ButtonPress-1>", self._start_drag)
            w.bind("<B1-Motion>", self._on_drag)
            w.bind("<ButtonRelease-1>", self._stop_drag)
            w.bind("<Button-3>", self._show_menu)
            w.bind("<Double-Button-1>", lambda e: self._launch_dashboard())

    def _start_drag(self, event):
        self._drag_x = event.x_root - self.root.winfo_x()
        self._drag_y = event.y_root - self.root.winfo_y()

    def _on_drag(self, event):
        x = event.x_root - self._drag_x
        y = event.y_root - self._drag_y
        self.root.geometry(f"+{x}+{y}")

    def _stop_drag(self, event):
        x = self.root.winfo_x()
        y = self.root.winfo_y()
        self.config["widget"]["pos_x"] = x
        self.config["widget"]["pos_y"] = y
        save_config(self.config)

    def _show_menu(self, event):
        try:
            self.menu.tk_popup(event.x_root, event.y_root)
        finally:
            self.menu.grab_release()

    def _launch_dashboard(self):
        # Check if already running; if so, un-minimize it
        hwnd = user32.FindWindowW(None, "NetGuardian - Real-Time Internet, Router & Wi-Fi Command Center")
        if hwnd != 0:
            # SW_RESTORE = 9, SW_SHOW = 5
            user32.ShowWindow(hwnd, 9)
            user32.SetForegroundWindow(hwnd)
            return

        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startupinfo.wShowWindow = subprocess.SW_HIDE
        if getattr(sys, "frozen", False):
            subprocess.Popen([sys.executable], startupinfo=startupinfo, creationflags=subprocess.CREATE_NO_WINDOW)
        else:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            main_py = os.path.join(base_dir, "app.py")
            subprocess.Popen([sys.executable, main_py], cwd=base_dir, startupinfo=startupinfo, creationflags=subprocess.CREATE_NO_WINDOW)

    def _quick_boost(self):
        self.telemetry.flush_dns()
        self.telemetry.optimize_tcp_stack()
        self.dl_text.config(text="Boosted ⚡", fg="#38bdf8")
        self.root.after(1500, self._update_display)

    def _flush_dns(self):
        self.telemetry.flush_dns()
        self.dl_text.config(text="DNS Flushed!", fg="#38bdf8")
        self.root.after(1500, self._update_display)

    def _reset_pos(self):
        self.root.geometry("+120+80")
        self.config["widget"]["pos_x"] = 120
        self.config["widget"]["pos_y"] = 80
        save_config(self.config)

    def _schedule_poll(self):
        self._update_display()
        self.root.after(750, self._schedule_poll)

    def _update_display(self):
        try:
            # 1. Smart Auto-Docking: Hide pill if main NetGuardian dashboard is open & visible
            hwnd = user32.FindWindowW(None, "NetGuardian - Real-Time Internet, Router & Wi-Fi Command Center")
            if hwnd != 0 and user32.IsWindowVisible(hwnd) and not user32.IsIconic(hwnd):
                if not self._is_hidden:
                    self.root.withdraw()
                    self._is_hidden = True
                return
            else:
                if self._is_hidden:
                    self.root.deiconify()
                    self._is_hidden = False

            # 2. Synchronized Telemetry: Prefer reading master RAM buffer for 100% speed match
            shared = SharedTelemetryHub.read_state()
            now = time.time()
            if shared and (now - shared.get("time", 0)) < 2.5:
                dl_fmt = shared.get("download_formatted", "0.0 KB/s")
                ul_fmt = shared.get("upload_formatted", "0.0 KB/s")
                ping = shared.get("total_rtt_ms") or shared.get("hop1_ms")
            else:
                # Master app is not actively broadcasting; measure directly
                bw = self.telemetry.poll_bandwidth()
                dl_fmt = bw["download_formatted"]
                ul_fmt = bw["upload_formatted"]
                stages = self.telemetry.get_relay_stages()
                ping = stages.get("total_rtt_ms") or stages["hop1"]["ms"]

            self.dl_text.config(text=dl_fmt)
            self.ul_text.config(text=ul_fmt)

            if ping is not None:
                self.ping_text.config(text=f"{int(ping)}ms")
                if ping < 40:
                    self.ping_icon.config(fg="#10b981")
                elif ping < 90:
                    self.ping_icon.config(fg="#eab308")
                else:
                    self.ping_icon.config(fg="#ef4444")
            else:
                self.ping_text.config(text="--ms")
                self.ping_icon.config(fg="#64748b")
        except Exception:
            pass

    def run(self):
        if self._own_root:
            self.root.mainloop()

    def close(self):
        self.telemetry.stop()
        if self._mutex:
            kernel32.CloseHandle(self._mutex)
        self.root.destroy()
        if self._own_root:
            sys.exit(0)

if __name__ == "__main__":
    pill = SpeedPillWidget()
    pill.run()
