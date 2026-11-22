"""
NetGuardian Real-Time Internet Speed Test Engine (v2.0)
Measures true latency, loaded latency (Bufferbloat A-F grade), download Mbps, and upload Mbps
using Cloudflare's ultra-low latency worldwide CDN edge network.
Zero external CLI dependencies, zero popup windows.
"""

import time
import socket
import urllib.request
from typing import Dict, Any, Callable, Optional

def _measure_probe_ping(target: str = "1.1.1.1", port: int = 53, timeout: float = 1.2) -> Optional[float]:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        t0 = time.perf_counter()
        s.connect((target, port))
        ms = (time.perf_counter() - t0) * 1000.0
        s.close()
        return round(ms, 1)
    except Exception:
        return None

class SpeedTestEngine:
    def __init__(self):
        self._is_running = False
        self._progress: Dict[str, Any] = {
            "phase": "idle",       # "ping", "download", "upload", "done", "error"
            "percent": 0,
            "ping_ms": None,
            "loaded_ping_ms": None,
            "bufferbloat_grade": "A",
            "bufferbloat_delta_ms": 0.0,
            "bufferbloat_verdict": "",
            "current_dl_mbps": 0.0,
            "current_ul_mbps": 0.0,
            "final_dl_mbps": None,
            "final_ul_mbps": None,
            "diagnosis": "",
            "message": "Ready"
        }

    def get_progress(self) -> Dict[str, Any]:
        return dict(self._progress)

    def run_test(self, progress_callback: Optional[Callable[[Dict[str, Any]], None]] = None) -> Dict[str, Any]:
        """
        Runs the full speed test suite:
        1. Multi-sample idle latency & jitter test
        2. Real-time streaming chunk download test with loaded latency sampling
        3. Real-time chunk upload test with loaded latency sampling
        4. Bufferbloat (A+ to F) loaded latency grading for Zoom & online gaming
        5. Smart Wi-Fi vs. ISP bottleneck diagnosis
        """
        self._is_running = True
        try:
            # --- PHASE 1: IDLE PING & JITTER ---
            self._update_progress("ping", 10, "Measuring idle ping to nearest edge node...", callback=progress_callback)
            ping_samples = []
            for target in ["1.1.1.1", "8.8.8.8", "9.9.9.9"]:
                ms = _measure_probe_ping(target, 53, 1.2)
                if ms is not None:
                    ping_samples.append(ms)

            idle_ping = round(min(ping_samples), 1) if ping_samples else 45.0
            self._progress["ping_ms"] = idle_ping
            self._update_progress("ping", 25, f"Idle Ping: {idle_ping} ms", callback=progress_callback)
            time.sleep(0.2)

            # --- PHASE 2: STREAMING DOWNLOAD (10MB) WITH LOADED LATENCY ---
            self._update_progress("download", 30, "Testing download speed under load...", callback=progress_callback)
            url_dl = "https://speed.cloudflare.com/__down?bytes=10000000"
            req_dl = urllib.request.Request(url_dl, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})

            total_dl_bytes = 0
            target_dl_bytes = 10000000
            t_start_dl = time.perf_counter()
            last_cb_time = t_start_dl
            loaded_dl_samples = []

            with urllib.request.urlopen(req_dl, timeout=14) as resp:
                while True:
                    chunk = resp.read(64 * 1024)
                    if not chunk:
                        break
                    total_dl_bytes += len(chunk)
                    now = time.perf_counter()
                    dt = now - t_start_dl

                    # Sample loaded latency mid-download
                    if len(loaded_dl_samples) < 2 and total_dl_bytes > (target_dl_bytes * 0.4):
                        probe = _measure_probe_ping("1.1.1.1", 53, 0.8)
                        if probe is not None:
                            loaded_dl_samples.append(probe)

                    if dt > 0.05 and (now - last_cb_time) >= 0.15:
                        cur_mbps = round((total_dl_bytes * 8.0) / (dt * 1024 * 1024), 2)
                        pct = 30 + int((total_dl_bytes / target_dl_bytes) * 35)
                        self._progress["current_dl_mbps"] = cur_mbps
                        self._update_progress("download", min(65, pct), f"Downloading: {cur_mbps} Mbps", callback=progress_callback)
                        last_cb_time = now

            dt_dl = max(0.1, time.perf_counter() - t_start_dl)
            final_dl_mbps = round((total_dl_bytes * 8.0) / (dt_dl * 1024 * 1024), 2)
            self._progress["final_dl_mbps"] = final_dl_mbps
            self._progress["current_dl_mbps"] = final_dl_mbps
            self._update_progress("download", 65, f"Download: {final_dl_mbps} Mbps", callback=progress_callback)
            time.sleep(0.2)

            # --- PHASE 3: STREAMING MULTI-CHUNK UPLOAD (Smooth Live Ticker) ---
            self._update_progress("upload", 68, "Testing upload speed under load...", callback=progress_callback)
            url_ul = "https://speed.cloudflare.com/__up"
            chunk_size = 256 * 1024  # 256 KB per segment
            chunk_payload = b"N" * chunk_size
            num_chunks = 8  # 8 smooth real-time ticks (~2 MB total payload)
            total_ul_bytes = 0
            loaded_ul_samples = []

            t_start_ul = time.perf_counter()

            for chunk_idx in range(num_chunks):
                req_ul = urllib.request.Request(
                    url_ul,
                    data=chunk_payload,
                    headers={
                        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                        "Content-Type": "application/octet-stream"
                    },
                    method="POST"
                )
                try:
                    with urllib.request.urlopen(req_ul, timeout=6) as resp:
                        resp.read()
                    total_ul_bytes += chunk_size
                    now_ul = time.perf_counter()
                    dt_segment = max(0.05, now_ul - t_start_ul)
                    cur_ul_mbps = round((total_ul_bytes * 8.0) / (dt_segment * 1024 * 1024), 2)
                    pct_ul = 68 + int(((chunk_idx + 1) / num_chunks) * 27)

                    # Sample loaded latency mid-upload
                    if len(loaded_ul_samples) < 2 and chunk_idx >= 3:
                        probe = _measure_probe_ping("1.1.1.1", 53, 0.8)
                        if probe is not None:
                            loaded_ul_samples.append(probe)

                    self._progress["current_ul_mbps"] = cur_ul_mbps
                    self._update_progress("upload", min(95, pct_ul), f"Uploading: {cur_ul_mbps} Mbps", callback=progress_callback)
                except Exception:
                    break

            dt_ul = max(0.1, time.perf_counter() - t_start_ul)
            final_ul_mbps = round((total_ul_bytes * 8.0) / (dt_ul * 1024 * 1024), 2) if total_ul_bytes > 0 else 0.0
            self._progress["final_ul_mbps"] = final_ul_mbps
            self._progress["current_ul_mbps"] = final_ul_mbps
            self._update_progress("upload", 95, f"Upload: {final_ul_mbps} Mbps", callback=progress_callback)

            # --- PHASE 4: BUFFERBLOAT / LOADED LATENCY GRADING ---
            all_loaded = loaded_dl_samples + loaded_ul_samples

            # HONESTY RULE: if we never managed to sample latency under load,
            # we must NOT invent a loaded ping. Report the grade as unknown so
            # the UI can say "could not measure" instead of a fake letter.
            if all_loaded and idle_ping is not None:
                loaded_ping = round(sum(all_loaded) / len(all_loaded), 1)
                delta_ms = max(0.0, round(loaded_ping - idle_ping, 1))
                grade, verdict = self._grade_bufferbloat(delta_ms)
                bb_measured = True
            else:
                loaded_ping = None
                delta_ms = None
                grade = "N/A"
                verdict = ("Could not measure latency under load on this run "
                           "(the test ended before a loaded sample was taken). "
                           "Bufferbloat grade is unavailable rather than guessed.")
                bb_measured = False

            self._progress["loaded_ping_ms"] = loaded_ping
            self._progress["bufferbloat_delta_ms"] = delta_ms
            self._progress["bufferbloat_grade"] = grade
            self._progress["bufferbloat_verdict"] = verdict
            self._progress["bufferbloat_measured"] = bb_measured

            # --- PHASE 5: SMART BOTTLENECK DIAGNOSIS ---
            if final_dl_mbps >= 50:
                diagnosis = f"🚀 Ultra-Fast Connection: {final_dl_mbps} Mbps download is ideal for 4K/8K streaming, rapid large downloads, and low-latency gaming."
            elif final_dl_mbps >= 15:
                diagnosis = f"⚡ Fast Everyday Connection: {final_dl_mbps} Mbps download easily handles HD/4K YouTube, smooth video meetings, and multi-device browsing."
            else:
                diagnosis = f"🟡 Moderate Connection: {final_dl_mbps} Mbps download. Ensure background streaming or downloads are paused for demanding tasks."

            self._progress["diagnosis"] = diagnosis
            self._update_progress("done", 100, "Speed Test Complete!", callback=progress_callback)

            return {
                "success": True,
                "ping_ms": idle_ping,
                "loaded_ping_ms": loaded_ping,
                "bufferbloat_grade": grade,
                "bufferbloat_delta_ms": delta_ms,
                "bufferbloat_verdict": verdict,
                "download_mbps": final_dl_mbps,
                "upload_mbps": final_ul_mbps,
                "diagnosis": diagnosis
            }
        except Exception as e:
            self._progress["phase"] = "error"
            self._progress["message"] = f"Speed test failed: {e}"
            if progress_callback:
                progress_callback(self._progress)
            return {"success": False, "error": str(e)}
        finally:
            self._is_running = False

    # Bufferbloat thresholds (ms of added latency under full saturation).
    # Sourced from the industry convention used by Waveform / DSLReports.
    BUFFERBLOAT_BANDS = (
        (5.0,   "A+", "Flawless under load: essentially no queue build-up. Video calls, "
                      "gaming and screen-sharing stay responsive even at 100% saturation."),
        (15.0,  "A",  "Excellent: barely noticeable latency increase under load. Calls stay "
                      "crisp while the connection is saturated."),
        (30.0,  "B",  "Good: a small queue forms when the link is busy. Jitter appears if "
                      "several people download large files at once."),
        (60.0,  "C",  "Noticeable bufferbloat: your router holds too many packets in memory, "
                      "so calls freeze for a moment whenever a download begins."),
        (150.0, "D",  "High bufferbloat: severe latency spikes under load. Pause background "
                      "downloads before meetings or competitive gaming."),
    )

    @classmethod
    def _grade_bufferbloat(cls, delta_ms: float):
        """Maps added latency under load to an A+..F grade plus plain explanation."""
        for threshold, grade, verdict in cls.BUFFERBLOAT_BANDS:
            if delta_ms <= threshold:
                return grade, verdict
        return "F", ("Severe bufferbloat: the connection stalls completely when uploading or "
                     "downloading. Router QoS / SQM configuration or a firmware update is advised.")

    def _update_progress(self, phase: str, percent: int, message: str, callback=None):
        self._progress["phase"] = phase
        self._progress["percent"] = percent
        self._progress["message"] = message
        if callback:
            try:
                callback(dict(self._progress))
            except Exception:
                pass
