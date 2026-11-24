"""Look up who made a device from the first half of its hardware address.

Works offline from a bundled copy of the public IEEE list (core/data/oui.tsv.gz).
Phones that use a private/random Wi-Fi address have no maker in any list, so
those return None; the caller shows an honest label instead of a guess.
"""
import gzip
import os
import sys
from typing import Dict, Optional

_table: Optional[Dict[str, str]] = None

# Pick a plain device kind from well-known maker names (best effort, never exact).
_KIND_HINTS = (
    (("apple",), "Apple device"),
    (("samsung",), "Samsung device"),
    (("xiaomi", "redmi"), "Xiaomi device"),
    (("huawei", "honor"), "Huawei device"),
    (("oppo", "oneplus", "vivo", "realme", "transsion", "tecno", "infinix"), "Android phone"),
    (("google", "nest"), "Google device"),
    (("amazon",), "Amazon device"),
    (("sony",), "Sony device"),
    (("lg electronics",), "LG device"),
    (("tp-link", "tenda", "netgear", "asus", "d-link", "ubiquiti", "mikrotik", "zyxel", "cisco"), "Network gear"),
    (("intel", "realtek", "dell", "lenovo", "hewlett", "hp ", "microsoft", "acer", "msi", "micro-star"), "Computer"),
    (("espressif", "tuya", "shelly", "sonoff"), "Smart-home gadget"),
    (("roku", "vizio", "tcl", "hisense"), "TV or streamer"),
    (("nintendo", "valve", "sony interactive"), "Game console"),
)


def _data_path() -> str:
    base = getattr(sys, "_MEIPASS", None) or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, "core", "data", "oui.tsv.gz")


def _load() -> Dict[str, str]:
    global _table
    if _table is None:
        table: Dict[str, str] = {}
        try:
            with gzip.open(_data_path(), "rt", encoding="utf-8") as f:
                for line in f:
                    key, _, name = line.rstrip("\n").partition("\t")
                    if key and name:
                        table[key] = name
        except OSError:
            pass
        _table = table
    return _table


def is_private_mac(mac: str) -> bool:
    """True for random/private addresses (the 'locally administered' bit)."""
    try:
        return bool(int(mac.replace("-", ":").split(":")[0], 16) & 0x02)
    except (ValueError, IndexError):
        return False


def maker_for_mac(mac: str) -> Optional[str]:
    if not mac or mac == "--" or is_private_mac(mac):
        return None
    key = mac.replace("-", "").replace(":", "").upper()[:6]
    return _load().get(key)


def kind_for_maker(maker: Optional[str]) -> Optional[str]:
    if not maker:
        return None
    low = maker.lower()
    for words, label in _KIND_HINTS:
        if any(w in low for w in words):
            return label
    return None
