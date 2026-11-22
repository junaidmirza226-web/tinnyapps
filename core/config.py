"""
NetGuardian Configuration Manager
Stores preferences, gateway targets, widget positioning, and personalized device names.
"""

import os
import json
import time
from typing import Dict, Any

DEFAULT_CONFIG: Dict[str, Any] = {
    "version": "1.0.0",
    "gateway_ip": "auto",
    "secondary_hop_ip": "192.168.0.1",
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
    "tagged_devices": {
        "192.168.100.1": {
            "name": "Huawei EchoLife ONT (Main Gateway)",
            "model": "Huawei GPON Fiber Terminal",
            "type": "gateway"
        },
        "192.168.100.4": {
            "name": "Tenda Sub-Router (WAN Link)",
            "model": "Tenda Wireless-N Router",
            "type": "router"
        },
        "192.168.100.9": {
            "name": "HP Elite Dragonfly G3 (This PC)",
            "model": "HP Dragonfly 12th Gen (Intel Wi-Fi 6E)",
            "type": "pc"
        },
        "192.168.100.10": {
            "name": "My Mobile Phone",
            "model": "Smartphone (Android / Vivo)",
            "type": "phone"
        },
        "192.168.0.103": {
            "name": "RealMe GT6",
            "model": "Smartphone (RealMe GT Series)",
            "type": "phone"
        }
    },
    "household_devices": {
        "c8:3a:35:30:1c:28": {
            "mac": "c8:3a:35:30:1c:28",
            "ip": "192.168.100.4",
            "name": "Tenda Sub-Router (WAN Link)",
            "model": "Tenda Wireless-N Router",
            "type": "router",
            "router_origin": "Tenda Sub-Router (WAN Link)"
        },
        "72:ad:08:ae:f5:d5": {
            "mac": "72:ad:08:ae:f5:d5",
            "ip": "192.168.0.103",
            "name": "RealMe GT6",
            "model": "Smartphone (RealMe GT Series)",
            "type": "phone",
            "router_origin": "Tenda Sub-Router"
        },
        "4a:55:7d:20:ca:4b": {
            "mac": "4a:55:7d:20:ca:4b",
            "ip": "192.168.100.10",
            "name": "My Mobile Phone",
            "model": "Smartphone (Android / Vivo)",
            "type": "phone",
            "router_origin": "Huawei Main Router"
        }
    },
    "router_info": {
        "model": "Huawei HS8145C5 (EchoLife ONT)",
        "vendor": "Huawei Technologies",
        "gateway_ip": "192.168.100.1",
        "status": "Linked",
        "learned": True,
        "mac_filter_url": "http://192.168.100.1/html/bbsp/security/macfilter.asp",
        "wlan_mac_filter_url": "http://192.168.100.1/html/bbsp/wlan/wlanmacfilter.asp"
    },
    "blocked_devices": {}
}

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
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
                merged = DEFAULT_CONFIG.copy()
                for k, v in data.items():
                    merged[k] = v
                return merged
        except Exception:
            pass
    return DEFAULT_CONFIG.copy()

def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except Exception:
        return False

def update_household_device(mac: str, ip: str, name: str, model: str, dev_type: str, router_origin: str) -> bool:
    """Stores all discovered devices across both subnets persistently."""
    if not mac or mac == "--":
        return False
    cfg = load_config()
    if "household_devices" not in cfg:
        cfg["household_devices"] = {}
    clean_mac = mac.strip().lower().replace("-", ":")
    existing = cfg["household_devices"].get(clean_mac, {})

    # Check if user previously tagged this device by IP or MAC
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
        "router_origin": router_origin or existing.get("router_origin") or "Household Network",
        "last_seen": int(time.time())
    }
    return save_config(cfg)

def get_household_devices() -> Dict[str, Any]:
    """Returns the persistent household registry of devices across both subnets."""
    cfg = load_config()
    return cfg.get("household_devices", {})

def tag_device(ip: str, name: str, model: str, dev_type: str = "phone", mac: str = "") -> bool:
    cfg = load_config()
    if "tagged_devices" not in cfg:
        cfg["tagged_devices"] = {}
    entry = {
        "name": name,
        "model": model,
        "type": dev_type
    }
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
        "model": "Huawei HS8145C5 (EchoLife ONT)",
        "vendor": "Huawei Technologies",
        "gateway_ip": "192.168.100.1",
        "status": "Linked",
        "learned": True,
        "mac_filter_url": "http://192.168.100.1/html/bbsp/security/macfilter.asp"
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
        "status": "Blocked"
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
