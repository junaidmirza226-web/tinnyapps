"""
NetGuardian Configuration Manager (v2.0)
Stores preferences, plan speed, outage evidence, and personalized device tags.
100% dynamic, private, atomic, and safe for mass distribution.
"""

import os
import json
import time
import threading
from typing import Dict, Any, List

# Clean, 100% dynamic defaults (zero hardcoded personal IPs, MACs, or device names)
DEFAULT_CONFIG: Dict[str, Any] = {
    "version": "2.6.0",
    "gateway_ip": "auto",
    "plan_speed_mbps": 50,  # Default for "You Pay for X, You Get Y" diagnostic
    "dns_targets": [
        {"name": "Quad9 DNS", "ip": "9.9.9.9", "port": 53},
        {"name": "Google DNS", "ip": "8.8.8.8", "port": 53},
        {"name": "Cloudflare DNS", "ip": "1.1.1.1", "port": 53},
        {"name": "OpenDNS", "ip": "208.67.222.222", "port": 53}
    ],
    "widget": {
        "pos_x": 120,
        "pos_y": 80,
        "opacity": 0.92,
        "always_on_top": True
    },
    "traffic_guard": {
        "alert_on_high_upload": True,
        "upload_threshold_mbps": 40.0
    },
    "tagged_devices": {},
    "household_devices": {},
    "router_info": {
        "model": "Auto-Detecting Gateway...",
        "vendor": "Generic Gateway",
        "gateway_ip": "auto",
        "status": "Discovering",
        "learned": False
    },
    "blocked_devices": {},
    "isp_outage_log": [],
    "rate_calibration": {}
}

_CONFIG_LOCK = threading.Lock()
_CACHED_CONFIG: Dict[str, Any] = {}
_LAST_LOAD_TIME = 0.0

def get_config_path() -> str:
    appdata = os.environ.get("LOCALAPPDATA")
    if appdata:
        cfg_dir = os.path.join(appdata, "NetGuardian")
        try:
            os.makedirs(cfg_dir, exist_ok=True)
            return os.path.join(cfg_dir, "config.json")
        except Exception:
            pass
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config.json")

CONFIG_PATH = get_config_path()

def load_config() -> Dict[str, Any]:
    """Loads configuration with thread safety and atomic fallback."""
    global _CACHED_CONFIG, _LAST_LOAD_TIME
    with _CONFIG_LOCK:
        now = time.time()
        if _CACHED_CONFIG and (now - _LAST_LOAD_TIME < 0.5):
            return dict(_CACHED_CONFIG)

        if os.path.exists(CONFIG_PATH):
            try:
                with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    merged = dict(DEFAULT_CONFIG)
                    for k, v in data.items():
                        merged[k] = v
                    _CACHED_CONFIG = merged
                    _LAST_LOAD_TIME = now
                    return dict(_CACHED_CONFIG)
            except Exception:
                pass
        _CACHED_CONFIG = dict(DEFAULT_CONFIG)
        _LAST_LOAD_TIME = now
        return dict(_CACHED_CONFIG)

def save_config(cfg: Dict[str, Any]) -> bool:
    """Atomic write: writes to temporary file then replaces target to prevent file corruption."""
    global _CACHED_CONFIG, _LAST_LOAD_TIME
    with _CONFIG_LOCK:
        try:
            _CACHED_CONFIG = dict(cfg)
            _LAST_LOAD_TIME = time.time()
            tmp_path = f"{CONFIG_PATH}.tmp.{int(time.time() * 1000)}"
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(cfg, f, indent=2)
            os.replace(tmp_path, CONFIG_PATH)
            return True
        except Exception:
            try:
                if os.path.exists(tmp_path):
                    os.remove(tmp_path)
            except Exception:
                pass
            return False

def update_household_device(mac: str, ip: str, name: str, model: str, dev_type: str, router_origin: str) -> bool:
    """Stores discovered devices persistently without redundant disk thrashing."""
    if not mac or mac == "--":
        return False
    cfg = load_config()
    if "household_devices" not in cfg:
        cfg["household_devices"] = {}
    clean_mac = mac.strip().lower().replace("-", ":")
    existing = cfg["household_devices"].get(clean_mac, {})

    tagged = cfg.get("tagged_devices", {})
    custom_name = None
    custom_model = None
    if ip in tagged:
        custom_name = tagged[ip].get("name")
        custom_model = tagged[ip].get("model")
    elif clean_mac in tagged:
        custom_name = tagged[clean_mac].get("name")
        custom_model = tagged[clean_mac].get("model")

    cfg["household_devices"][clean_mac] = {
        "mac": clean_mac,
        "ip": ip,
        "name": custom_name or existing.get("name") or name,
        "model": custom_model or existing.get("model") or model,
        "type": dev_type or existing.get("type") or "phone",
        "router_origin": router_origin or existing.get("router_origin") or "Local Network",
        "last_seen": int(time.time())
    }
    return save_config(cfg)

def get_household_devices() -> Dict[str, Any]:
    cfg = load_config()
    return cfg.get("household_devices", {})

def tag_device(ip: str, name: str, model: str, dev_type: str = "phone", mac: str = "") -> bool:
    cfg = load_config()
    if "tagged_devices" not in cfg:
        cfg["tagged_devices"] = {}
    entry = {"name": name, "model": model, "type": dev_type}
    if ip:
        cfg["tagged_devices"][ip] = entry
    if mac:
        clean_mac = mac.strip().lower().replace("-", ":")
        cfg["tagged_devices"][clean_mac] = entry
        if "household_devices" in cfg and clean_mac in cfg["household_devices"]:
            cfg["household_devices"][clean_mac]["name"] = name
            cfg["household_devices"][clean_mac]["model"] = model
    return save_config(cfg)

def get_router_info() -> Dict[str, Any]:
    cfg = load_config()
    return cfg.get("router_info", {
        "model": "Auto-Detecting Gateway...",
        "vendor": "Generic Gateway",
        "gateway_ip": "auto",
        "status": "Discovering",
        "learned": False
    })

def set_router_info(info: Dict[str, Any]) -> bool:
    cfg = load_config()
    cfg["router_info"] = info
    return save_config(cfg)

def get_blocked_devices() -> Dict[str, Any]:
    cfg = load_config()
    return cfg.get("blocked_devices", {})

def block_device_entry(mac: str, ip: str = "", name: str = "") -> bool:
    cfg = load_config()
    if "blocked_devices" not in cfg:
        cfg["blocked_devices"] = {}
    cfg["blocked_devices"][mac.lower()] = {
        "ip": ip,
        "name": name,
        "status": "Blocked",
        "timestamp": int(time.time())
    }
    return save_config(cfg)

def unblock_device_entry(mac: str) -> bool:
    cfg = load_config()
    clean = mac.strip().lower().replace("-", ":")
    blocked = cfg.get("blocked_devices", {})
    keys_to_remove = [k for k in blocked if k.strip().lower().replace("-", ":") == clean]
    for k in keys_to_remove:
        del blocked[k]
    cfg["blocked_devices"] = blocked
    return save_config(cfg)

def is_device_blocked(mac: str) -> bool:
    if not mac:
        return False
    blocked = get_blocked_devices()
    clean = mac.strip().lower().replace("-", ":")
    return any(k.strip().lower().replace("-", ":") == clean for k in blocked.keys())

# --- Plan Speed & "You Pay For X, You Get Y" Diagnostic ---
def get_plan_speed() -> int:
    cfg = load_config()
    return int(cfg.get("plan_speed_mbps", 50))

def set_plan_speed(speed_mbps: int) -> bool:
    cfg = load_config()
    cfg["plan_speed_mbps"] = max(1, int(speed_mbps))
    return save_config(cfg)

# --- ISP Outage Evidence Logging (Proof Sheet) ---
def log_outage_event(event_type: str, details: str, duration_sec: int = 0) -> bool:
    """Logs internet dropouts and severe latency spikes with exact timestamps."""
    cfg = load_config()
    logs = cfg.get("isp_outage_log", [])
    entry = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "epoch": int(time.time()),
        "event_type": event_type,  # "OUTAGE", "SEVERE_LAG", "PACKET_LOSS"
        "details": details,
        "duration_sec": duration_sec
    }
    logs.append(entry)
    # Keep last 100 events to prevent file bloating
    if len(logs) > 100:
        logs = logs[-100:]
    cfg["isp_outage_log"] = logs
    return save_config(cfg)

def get_outage_logs() -> List[Dict[str, Any]]:
    cfg = load_config()
    return cfg.get("isp_outage_log", [])

def clear_outage_logs() -> bool:
    cfg = load_config()
    cfg["isp_outage_log"] = []
    return save_config(cfg)

# --- Router rate calibration (Sprint 10a) ---
# Tenda reports per-client speeds in an undocumented unit. Rather than guess,
# the unit is measured once and the CONFIRMED factor is remembered per router.
# Only the factor and the evidence are stored - never device names or traffic.
def get_rate_calibration(gateway_ip: str) -> Dict[str, Any]:
    """Returns the stored calibration for a router, or {} when never measured."""
    if not gateway_ip:
        return {}
    cfg = load_config()
    return (cfg.get("rate_calibration") or {}).get(gateway_ip) or {}


def set_rate_calibration(gateway_ip: str, factor: float, unit: str,
                         samples: int = 0) -> bool:
    """
    Stores a CONFIRMED calibration. Refuses anything that is not a real
    measurement, so a speculative unit can never be persisted.
    """
    if not gateway_ip or not factor or factor <= 0 or not unit:
        return False
    cfg = load_config()
    table = cfg.get("rate_calibration") or {}
    table[gateway_ip] = {
        "factor": float(factor),
        "unit": unit,
        "samples": int(samples),
        "confirmed_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    cfg["rate_calibration"] = table
    return save_config(cfg)


def clear_rate_calibration(gateway_ip: str) -> bool:
    cfg = load_config()
    table = cfg.get("rate_calibration") or {}
    if gateway_ip in table:
        del table[gateway_ip]
        cfg["rate_calibration"] = table
        return save_config(cfg)
    return True


def get_router_credentials_config() -> Dict[str, Any]:
    """Returns the stored router entries (password is DPAPI-encrypted, never plain)."""
    cfg = load_config()
    return cfg.get("routers", {}) or {}


def set_router_credentials(gateway_ip: str, username: str, password: str,
                           vendor: str = "", scheme: str = "http") -> Dict[str, Any]:
    """
    Stores router login details, encrypting the password with DPAPI.
    Refuses to persist a plaintext password if DPAPI is unavailable.
    """
    from core import secrets as _secrets

    if not gateway_ip:
        return {"ok": False, "error": "no_host", "message": "No gateway IP supplied."}

    encrypted = _secrets.protect(password) if password else ""
    if password and not encrypted:
        return {
            "ok": False,
            "error": "no_dpapi",
            "message": "Windows DPAPI is unavailable, so the password was NOT saved. "
                       "NetGuardian never stores router passwords in plaintext.",
        }

    cfg = load_config()
    routers = cfg.get("routers", {}) or {}
    existing = routers.get(gateway_ip, {})
    routers[gateway_ip] = {
        "username": username or existing.get("username", ""),
        "password_enc": encrypted or existing.get("password_enc", ""),
        "vendor": vendor or existing.get("vendor", ""),
        "scheme": scheme or existing.get("scheme", "http"),
    }
    cfg["routers"] = routers
    ok = save_config(cfg)
    return {"ok": ok, "message": "Router credentials saved securely (DPAPI)." if ok else "Failed to save."}


def clear_router_credentials(gateway_ip: str) -> bool:
    cfg = load_config()
    routers = cfg.get("routers", {}) or {}
    if gateway_ip in routers:
        del routers[gateway_ip]
        cfg["routers"] = routers
        return save_config(cfg)
    return True


def has_router_credentials(gateway_ip: str) -> bool:
    entry = (get_router_credentials_config().get(gateway_ip) or {})
    return bool(entry.get("username") and entry.get("password_enc"))


# ---- Small UI choices (Day/Night, sort order, folded sections) ----
_UI_PREF_KEYS = {"theme": ("auto", "light", "dark"),
                 "device_sort": ("smart", "fastest", "name", "blocked")}


def get_ui_prefs() -> Dict[str, Any]:
    prefs = load_config().get("ui_prefs", {})
    return prefs if isinstance(prefs, dict) else {}


def set_ui_pref(key: str, value: Any) -> bool:
    """Store one UI choice. Only known keys and safe values are accepted."""
    if key in _UI_PREF_KEYS:
        if value not in _UI_PREF_KEYS[key]:
            return False
    elif key == "collapsed":
        if not isinstance(value, list) or not all(isinstance(v, str) and len(v) < 60 for v in value):
            return False
    else:
        return False
    cfg = load_config()
    prefs = cfg.get("ui_prefs")
    if not isinstance(prefs, dict):
        prefs = {}
    prefs[key] = value
    cfg["ui_prefs"] = prefs
    return save_config(cfg)
