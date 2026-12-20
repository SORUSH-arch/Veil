from __future__ import annotations
import ctypes
import json
import winreg
from core.win_timezone import STATE_DIR, STATE_FILE

INTERNET_SETTINGS_PATH = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
INTERNET_OPTION_SETTINGS_CHANGED = 39
INTERNET_OPTION_REFRESH = 37
DEFAULT_OVERRIDE = "<local>;localhost;127.*;10.*;192.168.*"


def _notify_wininet() -> None:
    wininet = ctypes.windll.wininet
    wininet.InternetSetOptionW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_void_p, ctypes.c_uint]
    wininet.InternetSetOptionW.restype = ctypes.c_bool
    wininet.InternetSetOptionW(None, INTERNET_OPTION_SETTINGS_CHANGED, None, 0)
    wininet.InternetSetOptionW(None, INTERNET_OPTION_REFRESH, None, 0)


def _read_state() -> dict:
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text(encoding="utf-8"))
        except Exception:
            return {}
    return {}


def _write_state(data: dict) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")


def get_system_proxy_status() -> tuple[bool, str]:
    with winreg.OpenKeyEx(winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS_PATH, 0, winreg.KEY_READ) as key:
        try:
            enabled, _ = winreg.QueryValueEx(key, "ProxyEnable")
        except FileNotFoundError:
            enabled = 0
        try:
            server, _ = winreg.QueryValueEx(key, "ProxyServer")
        except FileNotFoundError:
            server = ""
    return bool(enabled), str(server)


def normalize_wininet_proxy(raw: str) -> str:
    s = raw.strip()
    if not s:
        raise ValueError("Proxy address cannot be empty.")
    low = s.lower()
    if low.startswith("socks5://"):
        return "socks=" + s[9:]
    if low.startswith("socks://"):
        return "socks=" + s[8:]
    if low.startswith("http://"):
        return s[7:]
    if low.startswith("https://"):
        return s[8:]
    return s


def enable_system_proxy(raw_proxy: str) -> str:
    wininet_val = normalize_wininet_proxy(raw_proxy)
    state = _read_state()
    if "original_proxy" not in state:
        orig_en, orig_srv = get_system_proxy_status()
        state["original_proxy"] = {"enabled": orig_en, "server": orig_srv}
        _write_state(state)

    with winreg.OpenKeyEx(winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS_PATH, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, wininet_val)
        winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, DEFAULT_OVERRIDE)

    _notify_wininet()
    return wininet_val


def restore_system_proxy() -> str:
    state = _read_state()
    orig = state.pop("original_proxy", None)
    _write_state(state)

    enabled = 1 if (orig and orig.get("enabled")) else 0
    server = orig.get("server", "") if orig else ""

    with winreg.OpenKeyEx(winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS_PATH, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, enabled)
        if server:
            winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, server)
        else:
            try:
                winreg.DeleteValue(key, "ProxyServer")
            except FileNotFoundError:
                pass

    _notify_wininet()
    return f"Restored system proxy (enabled={bool(enabled)}, server='{server}')"