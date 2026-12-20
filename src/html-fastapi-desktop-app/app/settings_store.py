"""Persistent JSON settings store with optional Windows DPAPI encryption for API keys."""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes
import json
import os
import sys
from pathlib import Path
from typing import Any

from .schemas import AppSettings, SettingsUpdateRequest

DPAPI_PREFIX = "dpapi:"


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


def _dpapi_protect(plaintext: str) -> str:
    if not plaintext:
        return ""
    if sys.platform != "win32":
        return plaintext
    try:
        raw = plaintext.encode("utf-8")
        in_blob = _DATA_BLOB(len(raw), ctypes.create_string_buffer(raw, len(raw)))
        out_blob = _DATA_BLOB()
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        if not crypt32.CryptProtectData(
            ctypes.byref(in_blob),
            "WSSAgentSecret",
            None,
            None,
            None,
            0,
            ctypes.byref(out_blob),
        ):
            return plaintext
        try:
            encrypted = ctypes.string_at(out_blob.pbData, out_blob.cbData)
            return DPAPI_PREFIX + base64.b64encode(encrypted).decode("ascii")
        finally:
            kernel32.LocalFree(out_blob.pbData)
    except Exception:
        return plaintext


def _dpapi_unprotect(stored: str) -> str:
    if not stored or not stored.startswith(DPAPI_PREFIX):
        return stored or ""
    if sys.platform != "win32":
        return ""
    try:
        encrypted = base64.b64decode(stored[len(DPAPI_PREFIX):])
        in_blob = _DATA_BLOB(len(encrypted), ctypes.create_string_buffer(encrypted, len(encrypted)))
        out_blob = _DATA_BLOB()
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        if not crypt32.CryptUnprotectData(
            ctypes.byref(in_blob),
            None,
            None,
            None,
            None,
            0,
            ctypes.byref(out_blob),
        ):
            return ""
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData).decode("utf-8")
        finally:
            kernel32.LocalFree(out_blob.pbData)
    except Exception:
        return ""


SECRET_FIELDS = ("openai_api_key", "claude_api_key", "gemini_api_key")


def mask_secret(value: str) -> str:
    if not value:
        return ""
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}{'*' * (len(value) - 8)}{value[-4:]}"


class SettingsStore:
    """Loads and atomically persists application configuration in data/settings.json."""

    def __init__(self, settings_path: Path) -> None:
        self.settings_path = settings_path
        self._settings = self._load()

    def _load(self) -> AppSettings:
        if not self.settings_path.exists():
            defaults = AppSettings()
            # Respect env-level safe emulator default if requested (e.g., automated tests)
            if os.environ.get("WSS_AGENT_EMULATOR", "").lower() in ("1", "true", "yes"):
                defaults.emulator_mode = True
            self._save_raw(defaults)
            return defaults

        try:
            raw: dict[str, Any] = json.loads(self.settings_path.read_text(encoding="utf-8"))
            for field in SECRET_FIELDS:
                if field in raw and isinstance(raw[field], str):
                    raw[field] = _dpapi_unprotect(raw[field])
            return AppSettings(**raw)
        except Exception:
            defaults = AppSettings()
            return defaults

    def _save_raw(self, settings: AppSettings) -> None:
        self.settings_path.parent.mkdir(parents=True, exist_ok=True)
        data = settings.model_dump(mode="json")
        for field in SECRET_FIELDS:
            if data.get(field):
                data[field] = _dpapi_protect(data[field])
        tmp_path = self.settings_path.with_suffix(".json.tmp")
        tmp_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        tmp_path.replace(self.settings_path)

    def get(self) -> AppSettings:
        return self._settings.model_copy(deep=True)

    def get_public_dict(self) -> dict[str, Any]:
        """Return settings safe for UI rendering (API keys masked, presence flags included)."""
        data = self._settings.model_dump(mode="json")
        for field in SECRET_FIELDS:
            raw_val = data.get(field, "")
            data[f"{field}_set"] = bool(raw_val)
            data[f"{field}_masked"] = mask_secret(raw_val)
            data[field] = ""  # Never send raw keys back to browser
        return data

    def update(self, patch: SettingsUpdateRequest) -> AppSettings:
        current = self._settings.model_dump()
        updates = patch.model_dump(exclude_none=True)
        for field in SECRET_FIELDS:
            # Keep existing key if frontend sends empty string unless explicitly cleared with "__CLEAR__"
            if field in updates:
                if updates[field] == "__CLEAR__":
                    updates[field] = ""
                elif updates[field] == "":
                    del updates[field]
        current.update(updates)
        self._settings = AppSettings(**current)
        self._save_raw(self._settings)
        return self.get()
