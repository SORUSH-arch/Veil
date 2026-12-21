"""Read-only Windows x64 Win32 ABI smoke tests (zero host mutations).

Executes real unmocked read-only Win32 calls and statically verifies that every
Win32 ctypes function binding across core/, service/, and ui/ explicitly sets
both .argtypes and .restype so x64 handle/pointer overflows cannot slip past mocks.
"""

from __future__ import annotations

import ast
import ctypes
import os
import sys
import uuid
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows-only ABI smoke tests")

ROOT = Path(__file__).resolve().parent.parent


def _collect_unbound_win32_calls(source_dirs: tuple[str, ...]) -> list[str]:
    """Return 'path:line dll.Func missing argtypes/restype' for every unannotated Win32 call."""
    missing: list[str] = []
    for folder in source_dirs:
        for path in sorted((ROOT / folder).rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            dll_vars: set[str] = set()
            assigned_argtypes: set[str] = set()
            assigned_restype: set[str] = set()
            calls: list[tuple[int, str, str]] = []

            for node in ast.walk(tree):
                # Track direct assignments like: kernel32 = ctypes.WinDLL(...)
                if isinstance(node, ast.Assign):
                    if isinstance(node.value, ast.Call) and isinstance(
                        node.value.func, ast.Attribute
                    ):
                        if node.value.func.attr == "WinDLL":
                            for target in node.targets:
                                if isinstance(target, ast.Name):
                                    dll_vars.add(target.id)
                                elif isinstance(target, ast.Attribute):
                                    dll_vars.add(target.attr)
                    elif isinstance(node.value, ast.Attribute) and node.value.attr in (
                        "windll",
                        "shell32",
                        "wininet",
                    ):
                        for target in node.targets:
                            if isinstance(target, ast.Name):
                                dll_vars.add(target.id)
                    # Track conditional assignment: x = ... if ... else ctypes.WinDLL(...)
                    if isinstance(node.value, ast.IfExp) and isinstance(
                        node.value.orelse, ast.Call
                    ):
                        fn = node.value.orelse.func
                        if isinstance(fn, ast.Attribute) and fn.attr == "WinDLL":
                            for target in node.targets:
                                if isinstance(target, ast.Name):
                                    dll_vars.add(target.id)
                                elif isinstance(target, ast.Attribute):
                                    dll_vars.add(target.attr)
                    # Track .argtypes / .restype assignments on any <dll>.<Func>.argtypes
                    for target in node.targets:
                        if isinstance(target, ast.Attribute) and isinstance(
                            target.value, ast.Attribute
                        ):
                            if target.attr == "argtypes":
                                assigned_argtypes.add(target.value.attr)
                            elif target.attr == "restype":
                                assigned_restype.add(target.value.attr)

                # Track getattr-loop signature dicts (e.g. Win32WFPDriver._SIGNATURES)
                if isinstance(node, ast.Dict):
                    for key in node.keys:
                        if (
                            isinstance(key, ast.Constant)
                            and isinstance(key.value, str)
                            and key.value.startswith("Fwpm")
                        ):
                            assigned_argtypes.add(key.value)
                            assigned_restype.add(key.value)

            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    owner = node.func.value
                    owner_name: str | None = None
                    if isinstance(owner, ast.Name) and owner.id in dll_vars:
                        owner_name = owner.id
                    elif isinstance(owner, ast.Attribute) and owner.attr in dll_vars:
                        owner_name = owner.attr
                    elif (
                        isinstance(owner, ast.Attribute)
                        and isinstance(owner.value, ast.Attribute)
                        and owner.value.attr == "windll"
                    ):
                        owner_name = f"windll.{owner.attr}"
                    if owner_name is None:
                        continue
                    fn_name = node.func.attr
                    calls.append((node.lineno, owner_name, fn_name))

            rel = path.relative_to(ROOT).as_posix()
            for lineno, owner_name, fn_name in calls:
                # GetLastError is only invoked on fake non-CDLL test doubles in SingleInstanceMutex.
                if rel == "core/single_instance.py" and fn_name == "GetLastError":
                    continue
                if fn_name not in assigned_argtypes:
                    missing.append(f"{rel}:{lineno} {owner_name}.{fn_name} missing .argtypes")
                if fn_name not in assigned_restype:
                    missing.append(f"{rel}:{lineno} {owner_name}.{fn_name} missing .restype")
    return missing


def _collect_byref_array_or_buffer_mismatches(source_dirs: tuple[str, ...]) -> list[str]:
    """Return 'path:line' for any ctypes.byref(x) where x is a ctypes array or string buffer."""
    issues: list[str] = []
    for folder in source_dirs:
        for path in sorted((ROOT / folder).rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            array_vars: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                    fn = node.value.func
                    is_buffer_factory = (
                        isinstance(fn, ast.Attribute)
                        and fn.attr in ("create_unicode_buffer", "create_string_buffer")
                    ) or (
                        isinstance(fn, ast.Name)
                        and fn.id in ("create_unicode_buffer", "create_string_buffer")
                    )
                    # Detect (T * N)(...) array constructors
                    is_array_ctor = isinstance(fn, ast.BinOp) and isinstance(fn.op, ast.Mult)
                    if is_buffer_factory or is_array_ctor:
                        for target in node.targets:
                            if isinstance(target, ast.Name):
                                array_vars.add(target.id)
                elif isinstance(node, ast.AnnAssign) and isinstance(node.value, ast.Call):
                    fn = node.value.func
                    is_buffer_factory = (
                        isinstance(fn, ast.Attribute)
                        and fn.attr in ("create_unicode_buffer", "create_string_buffer")
                    ) or (
                        isinstance(fn, ast.Name)
                        and fn.id in ("create_unicode_buffer", "create_string_buffer")
                    )
                    is_array_ctor = isinstance(fn, ast.BinOp) and isinstance(fn.op, ast.Mult)
                    if (is_buffer_factory or is_array_ctor) and isinstance(node.target, ast.Name):
                        array_vars.add(node.target.id)

            rel = path.relative_to(ROOT).as_posix()
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "byref"
                    and node.args
                    and isinstance(node.args[0], ast.Name)
                    and node.args[0].id in array_vars
                ):
                    issues.append(
                        f"{rel}:{node.lineno} ctypes.byref({node.args[0].id}) passes "
                        "pointer-to-array instead of element pointer"
                    )
    return issues


def test_all_win32_ctypes_bindings_declare_argtypes_and_restype() -> None:
    missing = _collect_unbound_win32_calls(("core", "service", "ui", "backends/windows"))
    assert missing == [], "Unannotated Win32 ctypes calls found:\n" + "\n".join(missing)


def test_no_ctypes_byref_on_arrays_or_buffers() -> None:
    issues = _collect_byref_array_or_buffer_mismatches(
        ("core", "service", "ui", "backends/windows")
    )
    assert issues == [], "Invalid ctypes.byref(array/buffer) calls found:\n" + "\n".join(issues)


def test_run_under_scm_passes_valid_service_table_pointer() -> None:
    from service.veil_service import _SERVICE_TABLE_ENTRYW, SERVICE_NAME, VeilWindowsService

    seen: list[tuple[str | None, bool, bool]] = []
    stub_type = ctypes.CFUNCTYPE(ctypes.c_bool, ctypes.POINTER(_SERVICE_TABLE_ENTRYW))

    def _dispatch_stub(table_ptr: object) -> bool:
        ptr = ctypes.cast(table_ptr, ctypes.POINTER(_SERVICE_TABLE_ENTRYW))
        seen.append(
            (ptr[0].lpServiceName, bool(ptr[0].lpServiceProc), ptr[1].lpServiceName is None)
        )
        return True

    dispatch_fn = stub_type(_dispatch_stub)
    svc = VeilWindowsService()
    svc._advapi32 = type(
        "_Advapi32Stub",
        (),
        {"StartServiceCtrlDispatcherW": dispatch_fn},
    )()  # type: ignore[assignment]

    # Sanity check: passing byref(array) would fail with ArgumentError under this CFUNCTYPE stub.
    bad_table = (_SERVICE_TABLE_ENTRYW * 2)()
    with pytest.raises(ctypes.ArgumentError):
        dispatch_fn(ctypes.byref(bad_table))

    rc = svc.run_under_scm()
    assert rc == 0
    assert seen == [(SERVICE_NAME, True, True)]


def test_veil_service_cli_help_and_unknown_flag_never_touch_scm(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from service import veil_service

    called = False

    def _fail_scm(self: object) -> int:
        nonlocal called
        called = True
        raise AssertionError("run_under_scm must not be called for --help or unknown flags")

    monkeypatch.setattr(veil_service.VeilWindowsService, "run_under_scm", _fail_scm)

    assert veil_service.main(["--help"]) == 0
    out = capsys.readouterr().out
    assert "usage:" in out.lower()
    assert "--emergency-restore" in out
    assert not called

    assert veil_service.main(["-h"]) == 0
    assert not called

    assert veil_service.main(["--definitely-not-a-flag"]) == 2
    err = capsys.readouterr().err
    assert "usage:" in err.lower()
    assert not called


def test_real_win32_sid_and_mutex_name_unmocked() -> None:
    from core.single_instance import (
        SingleInstanceMutex,
        build_tray_mutex_name,
        get_current_user_sid,
    )

    sid = get_current_user_sid()
    assert sid.startswith("S-1-"), f"Expected real Windows SID, got {sid!r}"

    mutex_name = build_tray_mutex_name()
    assert mutex_name.startswith("Local\\VeilTray_S-1-")

    # Ephemeral process-local mutex test verifying ERROR_ALREADY_EXISTS detection via get_last_error
    test_name = f"Local\\VeilABISmoke_{uuid.uuid4().hex}"
    m1 = SingleInstanceMutex(name=test_name)
    m2 = SingleInstanceMutex(name=test_name)
    try:
        assert m1.acquire() is True
        assert m2.acquire() is False
    finally:
        m2.release()
        m1.release()


def test_real_win32_sddl_and_read_only_helpers_unmocked() -> None:
    from core.electron_apps import _win32_list_processes
    from core.net_events import get_active_default_adapter_key
    from core.sys_utils import get_system_directory, is_admin
    from core.win_timezone import get_current_windows_tz
    from service.security import (
        PROGRAMDATA_DIR_SDDL,
        SERVICE_PIPE_SDDL,
        _win32_active_console_session,
        sddl_security_attributes,
    )
    from service.wfp_engine import detect_active_vpn_tunnel_luid

    for sddl in (SERVICE_PIPE_SDDL, PROGRAMDATA_DIR_SDDL):
        with sddl_security_attributes(sddl) as sa:
            assert sa.nLength == 24
            assert sa.lpSecurityDescriptor

    sys_dir = get_system_directory()
    assert sys_dir.is_dir()
    assert isinstance(is_admin(), bool)
    assert isinstance(get_current_windows_tz(), str) and get_current_windows_tz()
    assert get_active_default_adapter_key().startswith(("if-", "default"))
    assert isinstance(_win32_active_console_session(), int)
    luid = detect_active_vpn_tunnel_luid()
    assert luid is None or (isinstance(luid, int) and luid > 0)

    procs = _win32_list_processes()
    my_pid = os.getpid()
    assert any(p.get("pid") == my_pid and p.get("exe_name") for p in procs)


def test_runtime_dll_bindings_have_explicit_argtypes_and_restype() -> None:
    from service.pipe_server import NamedPipeServer
    from service.veil_service import VeilWindowsService
    from service.wfp_engine import Win32WFPDriver

    # fwpuclnt.dll bindings (zero WFP engine calls)
    drv = Win32WFPDriver()
    for fn_name, (_args, expected_res) in Win32WFPDriver._SIGNATURES.items():
        fn = getattr(drv._fwpuclnt, fn_name)
        assert fn.argtypes is not None, f"fwpuclnt.{fn_name}.argtypes is None"
        if expected_res is None:
            # C void function (FwpmFreeMemory0)
            assert fn.restype is None
        else:
            assert fn.restype is expected_res, f"fwpuclnt.{fn_name}.restype mismatch"

    # advapi32 SCM bindings (zero SCM calls)
    svc = VeilWindowsService()
    for fn_name in (
        "RegisterServiceCtrlHandlerExW",
        "SetServiceStatus",
        "StartServiceCtrlDispatcherW",
    ):
        fn = getattr(svc._advapi32, fn_name)
        assert fn.argtypes is not None, f"advapi32.{fn_name}.argtypes is None"
        assert fn.restype is not None, f"advapi32.{fn_name}.restype is None"

    # kernel32 Named Pipe bindings (zero pipe creation)
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    NamedPipeServer._bind_kernel32_pipe(k32)
    for fn_name in (
        "CreateNamedPipeW",
        "ConnectNamedPipe",
        "DisconnectNamedPipe",
        "ReadFile",
        "WriteFile",
        "FlushFileBuffers",
        "CloseHandle",
    ):
        fn = getattr(k32, fn_name)
        assert fn.argtypes is not None, f"kernel32.{fn_name}.argtypes is None"
        assert fn.restype is not None, f"kernel32.{fn_name}.restype is None"
