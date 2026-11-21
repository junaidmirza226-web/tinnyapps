"""
NetGuardian Configuration Manager
Stores preferences, gateway targets, widget positioning, and personalized device names.
"""

import os
import json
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
        }
    }
}

CONFIG_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config.json")

def load_config() -> Dict[str, Any]:
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
                merged = DEFAULT_CONFIG.copy()
                for k, v in data.items():
                    if isinstance(v, dict) and k in merged and isinstance(merged[k], dict):
                        merged[k] = {**merged[k], **v}
                    else:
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

def tag_device(ip: str, name: str, model: str, dev_type: str = "phone") -> bool:
    cfg = load_config()
    if "tagged_devices" not in cfg:
        cfg["tagged_devices"] = {}
    cfg["tagged_devices"][ip] = {
        "name": name,
        "model": model,
        "type": dev_type
    }
    return save_config(cfg)
