"""
NetGuardian Secret Vault (zero dependencies)

Router admin passwords must never sit in plaintext config.json. This module
wraps Windows DPAPI (CryptProtectData / CryptUnprotectData) via ctypes, which
encrypts data against the current Windows user account.

Design rules:
  * Never write a password to disk in plaintext, ever.
  * If DPAPI is unavailable, do NOT silently fall back to plaintext -
    refuse to persist and tell the user.
  * Round-trip failures are explicit, never silent.
"""

import base64
import ctypes
from ctypes import wintypes
from typing import Optional

_CRYPTPROTECT_UI_FORBIDDEN = 0x01


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


def _blob_from_bytes(raw: bytes) -> _DATA_BLOB:
    buf = ctypes.create_string_buffer(raw, len(raw))
    return _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))


def _bytes_from_blob(blob: _DATA_BLOB) -> bytes:
    if not blob.pbData or blob.cbData == 0:
        return b""
    return ctypes.string_at(blob.pbData, blob.cbData)


def _crypt32():
    try:
        return ctypes.windll.crypt32
    except Exception:
        return None


def _kernel32():
    try:
        return ctypes.windll.kernel32
    except Exception:
        return None


def dpapi_available() -> bool:
    """True only when Windows DPAPI can actually be used on this host."""
    return _crypt32() is not None and _kernel32() is not None


def protect(plaintext: str) -> Optional[str]:
    """
    Encrypts a secret for the current Windows user.
    Returns a base64 blob, or None when DPAPI is unavailable (caller must
    then refuse to persist rather than storing plaintext).
    """
    if not plaintext:
        return None
    crypt32 = _crypt32()
    kernel32 = _kernel32()
    if not crypt32 or not kernel32:
        return None

    try:
        raw = plaintext.encode("utf-8")
        in_blob = _blob_from_bytes(raw)
        out_blob = _DATA_BLOB()
        ok = crypt32.CryptProtectData(
            ctypes.byref(in_blob),
            "NetGuardian",
            None,
            None,
            None,
            _CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        )
        if not ok:
            return None
        try:
            return base64.b64encode(_bytes_from_blob(out_blob)).decode("ascii")
        finally:
            kernel32.LocalFree(out_blob.pbData)
    except Exception:
        return None


def unprotect(blob_b64: str) -> Optional[str]:
    """Decrypts a DPAPI blob produced by protect(). None on any failure."""
    if not blob_b64:
        return None
    crypt32 = _crypt32()
    kernel32 = _kernel32()
    if not crypt32 or not kernel32:
        return None

    try:
        raw = base64.b64decode(blob_b64)
        in_blob = _blob_from_bytes(raw)
        out_blob = _DATA_BLOB()
        ok = crypt32.CryptUnprotectData(
            ctypes.byref(in_blob),
            None,
            None,
            None,
            None,
            _CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        )
        if not ok:
            return None
        try:
            return _bytes_from_blob(out_blob).decode("utf-8", errors="replace")
        finally:
            kernel32.LocalFree(out_blob.pbData)
    except Exception:
        return None
