"""Per-user HKCU Windows System Proxy management with strict validation and ProxyOverride backup."""

from __future__ import annotations

import contextlib
import ctypes
import winreg
from urllib.parse import urlsplit

from core.paths import get_user_state_file
from core.state_store import StateStore

INTERNET_SETTINGS_PATH = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
INTERNET_OPTION_SETTINGS_CHANGED = 39
INTERNET_OPTION_REFRESH = 37

DEFAULT_OVERRIDE = (
    "<local>;localhost;127.*;10.*;"
    "172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;"
    "172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;"
    "192.168.*;[::1]"
)

_FORBIDDEN_CHARS = frozenset(";\r\n\t\x00 ")


def _notify_wininet() -> None:
    try:
        wininet = ctypes.windll.wininet
        wininet.InternetSetOptionW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint,
            ctypes.c_void_p,
            ctypes.c_uint,
        ]
        wininet.InternetSetOptionW.restype = ctypes.c_bool
        wininet.InternetSetOptionW(None, INTERNET_OPTION_SETTINGS_CHANGED, None, 0)
        wininet.InternetSetOptionW(None, INTERNET_OPTION_REFRESH, None, 0)
    except (OSError, AttributeError):
        pass


def _read_hkcu_value(name: str) -> str | int | None:
    try:
        with winreg.OpenKeyEx(
            winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS_PATH, 0, winreg.KEY_READ
        ) as key:
            val, _ = winreg.QueryValueEx(key, name)
            if isinstance(val, (str, int)):
                return val
            return str(val)
    except (FileNotFoundError, PermissionError, OSError):
        return None


def get_system_proxy_status() -> tuple[bool, str]:
    """Return (enabled, raw_proxy_server) from HKCU Internet Settings safely."""
    enabled_raw = _read_hkcu_value("ProxyEnable")
    server_raw = _read_hkcu_value("ProxyServer")
    return bool(enabled_raw), str(server_raw) if server_raw is not None else ""


def validate_and_normalize_wininet_proxy(raw: str) -> str:
    """Strictly validate user proxy input and convert to WinINET ProxyServer format."""
    s = raw.strip()
    if not s:
        raise ValueError("Proxy address cannot be empty.")
    if any(ch in _FORBIDDEN_CHARS or ord(ch) < 32 for ch in s):
        raise ValueError("Proxy address contains invalid whitespace, delimiters, or control chars.")

    low = s.lower()
    is_socks = False
    if low.startswith(("socks5://", "socks5h://")):
        is_socks = True
        parse_target = "http://" + s.split("://", 1)[1]
    elif low.startswith("socks://"):
        is_socks = True
        parse_target = "http://" + s[8:]
    elif low.startswith("socks="):
        is_socks = True
        remainder = s[6:]
        if "=" in remainder:
            raise ValueError("Multi-protocol WinINET proxy syntax is not allowed.")
        parse_target = "http://" + remainder
    elif low.startswith(("http://", "https://")):
        parse_target = s
    else:
        if "=" in s or "://" in s:
            raise ValueError(f"Unsupported proxy scheme or syntax: {raw!r}")
        parse_target = "http://" + s

    parsed = urlsplit(parse_target)
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("Proxy address must not contain a path, query, or fragment.")
    if parsed.username or parsed.password:
        raise ValueError("Embedded credentials in Windows System Proxy are not supported.")
    host = parsed.hostname
    if not host:
        raise ValueError("Proxy hostname is missing.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Proxy port must be a valid integer between 1 and 65535.") from exc
    if port is None or not (1 <= port <= 65535):
        raise ValueError("Proxy port must be specified between 1 and 65535.")

    host_fmt = f"[{host}]" if ":" in host else host
    host_port = f"{host_fmt}:{port}"
    return f"socks={host_port}" if is_socks else host_port


def normalize_wininet_proxy(raw: str) -> str:
    """Compatibility alias for validate_and_normalize_wininet_proxy."""
    return validate_and_normalize_wininet_proxy(raw)


def wininet_to_url_proxy(raw: str) -> str:
    """Convert WinINET ProxyServer syntax (e.g. 'socks=127.0.0.1:10808') to RFC 3986 URL."""
    s = raw.strip()
    if not s:
        return ""
    low = s.lower()
    if low.startswith(("socks5://", "socks5h://", "http://", "https://")):
        return s
    if low.startswith("socks="):
        return f"socks5://{s[6:]}"
    if "://" not in s and "=" not in s:
        return f"http://{s}"
    return s


def _get_store(store: StateStore | None) -> StateStore:
    return store if store is not None else StateStore(get_user_state_file())


def enable_system_proxy(raw_proxy: str, *, store: StateStore | None = None) -> str:
    """Snapshot ProxyEnable, ProxyServer, and ProxyOverride, then enable HKCU proxy."""
    wininet_val = validate_and_normalize_wininet_proxy(raw_proxy)
    st = _get_store(store)

    orig_en, orig_srv = get_system_proxy_status()
    orig_override = _read_hkcu_value("ProxyOverride")
    baseline = {
        "enabled": orig_en,
        "server": orig_srv,
        "override": str(orig_override) if orig_override is not None else None,
    }
    st.record_apply("proxy", baseline, veil_owned=True)

    with winreg.CreateKeyEx(
        winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS_PATH, 0, winreg.KEY_SET_VALUE
    ) as key:
        winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, wininet_val)
        winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, DEFAULT_OVERRIDE)

    _notify_wininet()
    return wininet_val


def restore_system_proxy(*, store: StateStore | None = None) -> str:
    """Restore ProxyEnable, ProxyServer, and ProxyOverride (apply-before-pop, veil_owned)."""
    st = _get_store(store)
    entry = st.get_subsystem("proxy")
    if not entry or not entry.get("veil_owned"):
        return "No Veil-owned system proxy state recorded; nothing modified."

    baseline = entry.get("baseline") or {}
    enabled = 1 if baseline.get("enabled") else 0
    server = str(baseline.get("server") or "")
    override = baseline.get("override")

    with winreg.CreateKeyEx(
        winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS_PATH, 0, winreg.KEY_SET_VALUE
    ) as key:
        winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, enabled)
        if server:
            winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, server)
        else:
            with contextlib.suppress(FileNotFoundError):
                winreg.DeleteValue(key, "ProxyServer")

        if isinstance(override, str) and override:
            winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, override)
        else:
            with contextlib.suppress(FileNotFoundError):
                winreg.DeleteValue(key, "ProxyOverride")

    _notify_wininet()
    st.clear_after_restore("proxy")
    return f"Restored system proxy (enabled={bool(enabled)}, server='{server}')"
