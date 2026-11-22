"""
NetGuardian 24-Hour History Store (zero dependencies, stdlib sqlite3)

Records a 1-minute rollup of relay pings, throughput, device count and
loaded-latency samples, then auto-prunes anything older than the retention
window.

Design notes:
  * WAL mode so a UI read never blocks the sampler.
  * One row per wall-clock minute (UPSERT), so restarts and rapid calls both
    converge to exactly 1 sample/minute.
  * All writes are wrapped: a locked/corrupt DB must never take down telemetry.
  * Percentiles are computed for ping so the sparkline can show tail latency.
"""

import os
import sqlite3
import threading
import time
from typing import Dict, Any, List, Optional

RETENTION_HOURS = 24
SAMPLE_BUCKET_SECONDS = 60

_SCHEMA = """
CREATE TABLE IF NOT EXISTS samples (
    bucket        INTEGER PRIMARY KEY,
    ts            INTEGER NOT NULL,
    hop1_ms       REAL,
    hop2_ms       REAL,
    hop3_ms       REAL,
    hop4_ms       REAL,
    download_bps  REAL,
    upload_bps    REAL,
    device_count  INTEGER,
    loaded_latency_ms REAL
);
CREATE INDEX IF NOT EXISTS idx_samples_ts ON samples(ts);
"""


def _db_path() -> str:
    base = os.environ.get("LOCALAPPDATA")
    if base:
        folder = os.path.join(base, "NetGuardian")
        try:
            os.makedirs(folder, exist_ok=True)
            return os.path.join(folder, "netguardian_history.db")
        except Exception:
            pass
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "netguardian_history.db")


class HistoryStore:
    def __init__(self, path: Optional[str] = None, retention_hours: int = RETENTION_HOURS):
        self.path = path or _db_path()
        self.retention_hours = retention_hours
        self._lock = threading.Lock()
        self._ready = False
        self._init_db()

    # ------------------------------------------------------------------ #
    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=2.0)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _init_db(self) -> None:
        try:
            with self._connect() as conn:
                conn.executescript(_SCHEMA)
            self._ready = True
        except Exception:
            self._ready = False

    # ------------------------------------------------------------------ #
    def record_sample(self, hop1=None, hop2=None, hop3=None, hop4=None,
                      download_bps=None, upload_bps=None, device_count=None,
                      loaded_latency_ms=None, now: Optional[float] = None) -> bool:
        """
        Writes (or updates) the current minute's sample.
        Returns True on success; never raises.
        """
        if not self._ready:
            return False

        ts = int(now if now is not None else time.time())
        bucket = ts - (ts % SAMPLE_BUCKET_SECONDS)

        try:
            with self._lock, self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO samples
                        (bucket, ts, hop1_ms, hop2_ms, hop3_ms, hop4_ms,
                         download_bps, upload_bps, device_count, loaded_latency_ms)
                    VALUES (?,?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(bucket) DO UPDATE SET
                        ts = excluded.ts,
                        hop1_ms = COALESCE(excluded.hop1_ms, samples.hop1_ms),
                        hop2_ms = COALESCE(excluded.hop2_ms, samples.hop2_ms),
                        hop3_ms = COALESCE(excluded.hop3_ms, samples.hop3_ms),
                        hop4_ms = COALESCE(excluded.hop4_ms, samples.hop4_ms),
                        download_bps = COALESCE(excluded.download_bps, samples.download_bps),
                        upload_bps = COALESCE(excluded.upload_bps, samples.upload_bps),
                        device_count = COALESCE(excluded.device_count, samples.device_count),
                        loaded_latency_ms = COALESCE(excluded.loaded_latency_ms, samples.loaded_latency_ms)
                    """,
                    (bucket, ts, hop1, hop2, hop3, hop4,
                     download_bps, upload_bps, device_count, loaded_latency_ms),
                )
            return True
        except Exception:
            return False

    # ------------------------------------------------------------------ #
    def prune(self, now: Optional[float] = None) -> int:
        """Deletes samples older than the retention window. Returns rows removed."""
        if not self._ready:
            return 0
        cutoff = int((now if now is not None else time.time()) - self.retention_hours * 3600)
        try:
            with self._lock, self._connect() as conn:
                cur = conn.execute("DELETE FROM samples WHERE ts < ?", (cutoff,))
                return cur.rowcount or 0
        except Exception:
            return 0

    # ------------------------------------------------------------------ #
    def get_history_samples(self, hours: int = 24) -> List[Dict[str, Any]]:
        """Returns ascending samples for the last N hours; [] on any failure."""
        if not self._ready:
            return []
        cutoff = int(time.time() - max(1, hours) * 3600)
        try:
            with self._lock, self._connect() as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    "SELECT * FROM samples WHERE ts >= ? ORDER BY ts ASC",
                    (cutoff,),
                ).fetchall()
            return [dict(r) for r in rows]
        except Exception:
            return []

    # ------------------------------------------------------------------ #
    def get_summary(self, hours: int = 24) -> Dict[str, Any]:
        """
        Compact aggregate for the UI: counts, averages, percentiles and the
        worst observed value per metric. Percentiles are what actually tell you
        whether a connection *feels* bad.
        """
        samples = self.get_history_samples(hours)
        if not samples:
            return {"hours": hours, "count": 0, "metrics": {}, "samples": []}

        def series(key):
            return [s[key] for s in samples if s.get(key) is not None]

        def pct(values, p):
            if not values:
                return None
            ordered = sorted(values)
            idx = min(len(ordered) - 1, max(0, int(round((p / 100.0) * (len(ordered) - 1)))))
            return round(ordered[idx], 1)

        metrics: Dict[str, Any] = {}
        for name, key in (("hop1", "hop1_ms"), ("hop2", "hop2_ms"),
                          ("hop3", "hop3_ms"), ("hop4", "hop4_ms")):
            vals = series(key)
            if vals:
                metrics[name] = {
                    "avg": round(sum(vals) / len(vals), 1),
                    "p50": pct(vals, 50),
                    "p95": pct(vals, 95),
                    "max": round(max(vals), 1),
                    "min": round(min(vals), 1),
                }

        for name, key in (("download_bps", "download_bps"), ("upload_bps", "upload_bps")):
            vals = series(key)
            if vals:
                metrics[name] = {
                    "avg": round(sum(vals) / len(vals), 1),
                    "max": round(max(vals), 1),
                }

        dev = series("device_count")
        if dev:
            metrics["devices"] = {"max": max(dev), "avg": round(sum(dev) / len(dev), 1)}

        # Compact sparkline series (last 24h at 1 min = 1440 points; keep every
        # point but expose only the small numeric arrays the canvas needs).
        spark = {
            "ts": [s["ts"] for s in samples],
            "hop4": [s.get("hop4_ms") for s in samples],
            "download": [s.get("download_bps") for s in samples],
        }

        return {"hours": hours, "count": len(samples), "metrics": metrics, "sparkline": spark}


_store: Optional[HistoryStore] = None
_store_lock = threading.Lock()


def get_history() -> HistoryStore:
    global _store
    with _store_lock:
        if _store is None:
            _store = HistoryStore()
        return _store


def get_history_samples(hours: int = 24) -> List[Dict[str, Any]]:
    """Bridge-facing helper: last N hours of samples."""
    return get_history().get_history_samples(hours)

def analyze_window(samples: List[Dict[str, Any]], start_ts: float, end_ts: float) -> Dict[str, Any]:
    """
    Summarises one time window from raw samples.

    An "outage" here means a sample where the global hop (hop4) is missing OR
    exceeds 1000 ms - i.e. the internet was effectively unreachable during that
    minute. Hops are numeric or None; None never means zero.
    """
    in_window = [s for s in samples if start_ts <= s.get("ts", 0) <= end_ts]
    if not in_window:
        return {
            "window_start": int(start_ts), "window_end": int(end_ts),
            "samples": 0, "outages": 0, "outage_minutes": 0, "available": False,
            "avg_ping": None, "max_ping": None, "outage_ranges": [],
        }

    pings = [s["hop4_ms"] for s in in_window if s.get("hop4_ms") is not None]
    outage_samples = [
        s for s in in_window
        if s.get("hop4_ms") is None or (s.get("hop4_ms") or 0) > 1000
    ]

    # Collapse consecutive outage minutes into readable ranges
    ranges: List[Dict[str, int]] = []
    for s in outage_samples:
        ts = s["ts"]
        if ranges and ts - ranges[-1]["end"] <= SAMPLE_BUCKET_SECONDS * 2:
            ranges[-1]["end"] = ts
        else:
            ranges.append({"start": ts, "end": ts})

    return {
        "window_start": int(start_ts),
        "window_end": int(end_ts),
        "samples": len(in_window),
        "outages": len(ranges),
        "outage_minutes": len(outage_samples),
        "available": bool(pings),
        "avg_ping": round(sum(pings) / len(pings), 1) if pings else None,
        "max_ping": round(max(pings), 1) if pings else None,
        "outage_ranges": ranges,
    }


def get_overnight_report(now: Optional[float] = None) -> Dict[str, Any]:
    """
    The 'did my internet misbehave while I slept?' answer.

    The overnight window is the last 8 hours, which covers a typical sleep
    period regardless of timezone, and always has data if the app has run.
    """
    now = now if now is not None else time.time()
    samples = get_history_samples(24)
    start = now - 8 * 3600
    summary = analyze_window(samples, start, now)
    summary["label"] = "last 8 hours"
    summary["has_data"] = summary["samples"] > 0
    return summary
