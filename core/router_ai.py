"""
NetGuardian - Router AI & Device Control Bridge Engine
Modular backend adapter that maps router web interfaces and device controls.
Configurable for Google Gemini (Gemini 3.5 Flash-Lite, Gemini 3.8 Flash, Gemini 4)
or any future cloud LLM provider with a single-line model swap.
"""

import os
import json
import urllib.request
import urllib.error
from typing import Dict, Any, Optional

# --- CONFIGURATION (Single-line swappable model) ---
DEFAULT_AI_PROVIDER = "google"
DEFAULT_AI_MODEL = "gemini-3.5-flash-lite"
# Future upgrade options: "gemini-3.8-flash", "gemini-4-hydrogen"

CONFIG_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config.json")

# Built-in instant blueprints for common routers (works 100% offline with 0 API calls)
BUILTIN_BLUEPRINTS: Dict[str, Dict[str, Any]] = {
    "huawei": {
        "vendor": "Huawei Technologies",
        "model": "Huawei HS8145C5 (EchoLife GPON ONT)",
        "default_ip": "192.168.100.1",
        "login_path": "/",
        "mac_filter_path": "/html/bbsp/security/macfilter.asp",
        "wlan_mac_filter_path": "/html/bbsp/wlan/wlanmacfilter.asp",
        "lockout_threshold": 3,
        "notes": "EchoLife GPON ONT. Caution: errloginlockNum = 3 lockout on bad logins."
    },
    "tp-link": {
        "vendor": "TP-Link",
        "default_ip": "192.168.0.1",
        "login_path": "/",
        "mac_filter_path": "/#parentControl",
        "lockout_threshold": 5,
        "notes": "Archer / Deco / Wireless N series."
    },
    "tenda": {
        "vendor": "Tenda",
        "default_ip": "192.168.0.1",
        "login_path": "/login.html",
        "mac_filter_path": "/mac_filter.html",
        "lockout_threshold": 5,
        "notes": "Tenda Wireless-N / AC / Nova mesh."
    },
    "netgear": {
        "vendor": "Netgear",
        "default_ip": "192.168.1.1",
        "login_path": "/",
        "mac_filter_path": "/block_sites.htm",
        "lockout_threshold": 5,
        "notes": "Netgear Nighthawk / Orbi."
    },
    "d-link": {
        "vendor": "D-Link",
        "default_ip": "192.168.0.1",
        "login_path": "/",
        "mac_filter_path": "/adv_mac_filter.php",
        "lockout_threshold": 5,
        "notes": "D-Link DIR series."
    }
}

class RouterAIEngine:
    def __init__(self, model_name: str = DEFAULT_AI_MODEL):
        self.active_model = model_name
        self.active_provider = DEFAULT_AI_PROVIDER
        self._custom_blueprints: Dict[str, Dict[str, Any]] = {}
        self.load_custom_blueprints()

    def set_active_model(self, model_name: str) -> None:
        """Easily swap the active AI model anytime (e.g. gemini-3.5-flash-lite -> gemini-4-hydrogen)."""
        self.active_model = model_name

    def get_api_key(self) -> Optional[str]:
        """Safely retrieves API key from environment or local config with zero hardcoded credentials."""
        # 1. Environment variable
        key = os.environ.get("GEMINI_API_KEY")
        if key:
            return key.strip()

        # 2. Local config.json
        if os.path.exists(CONFIG_PATH):
            try:
                with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                    cfg = json.load(f)
                    ai_settings = cfg.get("ai_settings", {})
                    key = ai_settings.get("api_key")
                    if key:
                        return key.strip()
            except Exception:
                pass

        # 3. Local .env file
        env_file = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env")
        if os.path.exists(env_file):
            try:
                with open(env_file, "r", encoding="utf-8") as f:
                    for line in f:
                        if line.startswith("GEMINI_API_KEY="):
                            return line.split("=", 1)[1].strip().strip('"').strip("'")
            except Exception:
                pass

        return None

    def load_custom_blueprints(self) -> None:
        """Loads cached crowd-sourced blueprints from config.json."""
        if os.path.exists(CONFIG_PATH):
            try:
                with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                    cfg = json.load(f)
                    self._custom_blueprints = cfg.get("router_blueprints", {})
            except Exception:
                self._custom_blueprints = {}

    def save_blueprint(self, router_key: str, blueprint: Dict[str, Any]) -> bool:
        """Saves a new router blueprint to config.json so it is instant permanently."""
        self._custom_blueprints[router_key] = blueprint
        if os.path.exists(CONFIG_PATH):
            try:
                with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                    cfg = json.load(f)
                cfg["router_blueprints"] = self._custom_blueprints
                with open(CONFIG_PATH, "w", encoding="utf-8") as f:
                    json.dump(cfg, f, indent=2)
                return True
            except Exception:
                pass
        return False

    def resolve_router_blueprint(self, gateway_ip: str, vendor_hint: str = "") -> Dict[str, Any]:
        """Resolves blueprint from custom cache or built-ins based on IP or vendor."""
        # Check custom cache first
        key = f"{gateway_ip}_{vendor_hint.lower()}"
        if key in self._custom_blueprints:
            return self._custom_blueprints[key]

        # Match vendor in built-ins
        hint_lower = (vendor_hint or "").lower()
        for vendor_name, bp in BUILTIN_BLUEPRINTS.items():
            if vendor_name in hint_lower or bp.get("default_ip") == gateway_ip:
                return bp

        # Generic fallback
        return {
            "vendor": vendor_hint or "Standard Router",
            "default_ip": gateway_ip,
            "login_path": "/",
            "mac_filter_path": "/",
            "lockout_threshold": 5,
            "notes": "Standard Gateway Portal"
        }

    def get_mac_filter_url(self, gateway_ip: str, vendor_hint: str = "") -> str:
        """Generates the direct target URL to the router's access control/MAC filter screen."""
        bp = self.resolve_router_blueprint(gateway_ip, vendor_hint)
        path = bp.get("mac_filter_path", "/")
        if not path.startswith("/"):
            path = "/" + path
        return f"http://{gateway_ip}{path}"

    def analyze_router_html(self, html_snippet: str, vendor_hint: str = "") -> Dict[str, Any]:
        """
        Uses cloud AI (Gemini 3.5 Flash-Lite by default) to analyze router HTML/DOM
        and generate structured JSON navigation mappings.
        """
        api_key = self.get_api_key()
        if not api_key:
            return {
                "success": False,
                "error": "No Gemini API key found. Using built-in router blueprint.",
                "blueprint": self.resolve_router_blueprint("192.168.100.1", vendor_hint)
            }

        endpoint = f"https://generativelanguage.googleapis.com/v1beta/models/{self.active_model}:generateContent?key={api_key}"

        prompt = (
            "You are a network router automation specialist. Analyze this router HTML snippet and return ONLY a JSON object:\n"
            "{\n"
            '  "vendor": "Identified brand/model",\n'
            '  "login_path": "/path/to/login",\n'
            '  "mac_filter_path": "/path/to/mac_filtering_or_parental_control",\n'
            '  "lockout_threshold": 3 or 5,\n'
            '  "notes": "Lockout or special precautions"\n'
            "}\n"
            f"Vendor Hint: {vendor_hint}\n"
            f"HTML Snippet:\n{html_snippet[:4000]}"
        )

        payload = {
            "contents": [
                {
                    "parts": [{"text": prompt}]
                }
            ],
            "generationConfig": {
                "temperature": 0.1,
                "responseMimeType": "application/json"
            }
        }

        try:
            req = urllib.request.Request(
                endpoint,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST"
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                res_data = json.loads(resp.read().decode("utf-8"))
                text = res_data["candidates"][0]["content"]["parts"][0]["text"]
                blueprint = json.loads(text)
                return {
                    "success": True,
                    "model_used": self.active_model,
                    "blueprint": blueprint
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e),
                "model_used": self.active_model,
                "blueprint": self.resolve_router_blueprint("192.168.100.1", vendor_hint)
            }
