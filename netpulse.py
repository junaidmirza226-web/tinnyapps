"""
NetPulse - Floating Real-Time Internet Speed Meter
A lightweight, translucent, draggable pill widget for Windows.
"""

import sys
import os
import json
import subprocess
import tkinter as tk
from tkinter import font as tkfont
from network_engine import NetworkEngine

CONFIG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")

def load_config():
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {"pos_x": 120, "pos_y": 80, "opacity": 0.92}

def save_config(cfg):
    try:
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
    except Exception:
        pass

class NetPulsePill:
    def __init__(self):
        self.root = tk.Tk()
        self.engine = NetworkEngine()
        self.config = load_config()

        self._drag_x = 0
        self._drag_y = 0

        self._init_window()
        self._build_ui()
        self._bind_events()
        self._schedule_tick()

    def _init_window(self):
        self.root.title("NetPulse")
        self.root.overrideredirect(True)
        self.root.attributes("-topmost", True)
        self.root.attributes("-alpha", self.config.get("opacity", 0.92))

        x = self.config.get("pos_x", 120)
        y = self.config.get("pos_y", 80)
        self.root.geometry(f"250x42+{x}+{y}")
        self.root.configure(bg="#0b0f19")

    def _build_ui(self):
        # Subtle glowing border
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
        self.context_menu = tk.Menu(self.root, tearoff=0, bg="#1e293b", fg="#f1f5f9", activebackground="#0284c7")
        self.context_menu.add_command(label="🌐 Flush DNS Cache", command=self._flush_dns)
        self.context_menu.add_command(label="📌 Reset Position", command=self._reset_position)
        self.context_menu.add_separator()
        self.context_menu.add_command(label="❌ Exit NetPulse", command=self.close)

    def _bind_events(self):
        widgets = [self.root, self.border_frame, self.container, self.dl_icon, self.dl_text, self.ul_icon, self.ul_text, self.ping_icon, self.ping_text]
        for w in widgets:
            w.bind("<ButtonPress-1>", self._start_drag)
            w.bind("<B1-Motion>", self._on_drag)
            w.bind("<ButtonRelease-1>", self._stop_drag)
            w.bind("<Button-3>", self._show_menu)

    def _start_drag(self, event):
        self._drag_x = event.x_root - self.root.winfo_x()
        self._drag_y = event.y_root - self.root.winfo_y()

    def _on_drag(self, event):
        x = event.x_root - self._drag_x
        y = event.y_root - self._drag_y
        self.root.geometry(f"+{x}+{y}")

    def _stop_drag(self, event):
        self.config["pos_x"] = self.root.winfo_x()
        self.config["pos_y"] = self.root.winfo_y()
        save_config(self.config)

    def _show_menu(self, event):
        try:
            self.context_menu.tk_popup(event.x_root, event.y_root)
        finally:
            self.context_menu.grab_release()

    def _flush_dns(self):
        subprocess.run(["ipconfig", "/flushdns"], capture_output=True, text=True)
        self.dl_text.config(text="DNS Flushed!", fg="#38bdf8")
        self.root.after(1500, self._update_display)

    def _reset_position(self):
        self.root.geometry("+120+80")
        self.config["pos_x"] = 120
        self.config["pos_y"] = 80
        save_config(self.config)

    def _schedule_tick(self):
        self._update_display()
        self.root.after(850, self._schedule_tick)

    def _update_display(self):
        try:
            state = self.engine.poll()
            self.dl_text.config(text=state["download_formatted"])
            self.ul_text.config(text=state["upload_formatted"])

            ping = state["ping_ms"]
            if ping is not None:
                self.ping_text.config(text=f"{int(ping)}ms")
                if ping < 45:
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
        self.root.mainloop()

    def close(self):
        self.engine.stop()
        self.root.destroy()
        sys.exit(0)

if __name__ == "__main__":
    app = NetPulsePill()
    app.run()
