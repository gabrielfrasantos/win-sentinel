"""Integration tests against the real Windows APIs (WMI, COM, WinVerifyTrust, Task
Scheduler). They run on the Windows CI runners and are skipped elsewhere."""

import os
import sys
from pathlib import Path

import pytest

from winsentinel import authenticode, cleanup, drivers, security, startup, temperature, winapi, wmi
from winsentinel.report import Context

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows only")

needs_admin = pytest.mark.skipif(
    sys.platform != "win32" or not winapi.is_admin(), reason="needs administrator"
)


def test_wmi_query_and_errors():
    rows = wmi.query("SELECT Caption, Version FROM Win32_OperatingSystem")
    assert rows and "Windows" in rows[0]["Caption"]
    assert rows[0]["__CLASS"] == "Win32_OperatingSystem"
    with pytest.raises(wmi.WmiError):
        wmi.query("SELECT * FROM Sensor", r"root\NoSuchNamespaceHere")


def test_signatures():
    explorer = str(winapi.system_root() / "explorer.exe")
    status, signer = authenticode.verify(explorer)
    assert status == "signed" and "Microsoft" in signer


def test_unsigned_file(tmp_path):
    fake = tmp_path / "fake.exe"
    fake.write_bytes(b"MZ" + b"\x00" * 1022)
    assert authenticode.verify(str(fake))[0] in ("unsigned", "unknown")


def test_device_problems_and_rescan():
    assert isinstance(drivers.problem_devices(), list)
    drivers.rescan_devices()


def test_sensors_read_without_error():
    sample = temperature.read_sensors()
    assert isinstance(sample.sensors, list)


def test_system_collectors(tmp_path):
    info, errors = security.collect_system(Context())
    assert info.route is not None or errors
    assert isinstance(info.tasks, list) and info.tasks
    assert all(isinstance(e, str) for e in errors)
    assert security.read_registry()["winlogon"]
    assert isinstance(security.read_registry()["rdp_tcp"], dict)


def test_rdp_firewall_rules():
    found = security._rdp_firewall()
    assert found, "the Remote Desktop rule group exists on every Windows edition"
    assert all({"name", "enabled", "inbound", "allow", "remote"} <= set(r) for r in found)
    assert all(isinstance(r["remote"], list) for r in found)


def test_upnp_and_lockout_and_tailscale():
    assert isinstance(security._upnp(), list)
    [lockout] = security._lockout()
    assert lockout["threshold"] >= 0
    status = security.tailscale.status()
    assert {"installed", "backend", "peers"} <= set(status)
    assert security.tailscale.lock_enabled() in (None, True, False)


@needs_admin
def test_logon_events():
    events = security._logons()
    assert all(e["id"] in (4624, 4625) for e in events)
    assert all(e["type"] == 10 for e in events if e["id"] == 4624)


def test_recycle_bin_size():
    size, items = cleanup.recycle_bin_size()
    assert size >= 0 and items >= 0


def test_dns_flush():
    cleanup.flush_dns()


@needs_admin
def test_startup_task_round_trip(monkeypatch):
    monkeypatch.setattr(startup, "TASK_NAME", f"win-sentinel-test-{os.getpid()}")
    startup.enable()
    try:
        assert startup.is_enabled()
    finally:
        startup.disable()
    assert not startup.is_enabled()


@needs_admin
def test_short_capture(monkeypatch):
    from winsentinel import capture

    found = security.local_network()
    if found is None:
        pytest.skip("no network")
    summary = capture.capture(2, found[0], Context())
    assert summary.error == "" and Path(summary.file).exists()


def test_task_principals_and_permissions(tmp_path):
    from winsentinel import rules

    tasks = security._tasks()
    assert tasks and all({"user_id", "run_level", "workdir"} <= set(t) for t in tasks)
    admins = security._admins()
    assert admins and all(m["sid"].startswith("S-1-5-") for m in admins)
    notepad = str(winapi.system_root() / "System32" / "notepad.exe")
    writers = security.write_access(notepad)
    assert not [e for e in writers if rules.non_admin_writer(e, admins)]
    mine = tmp_path / "job.py"
    mine.write_text("print('hi')")
    assert security.write_access(str(mine))[0]["owner"]
    assert isinstance(security.task_acls(tasks[:20]), dict)


def test_trusted_locations():
    assert (winapi.windows_dir() / "explorer.exe").is_file()
    assert winapi.explorer().lower().endswith("\\explorer.exe")
    assert (winapi.known_folder("ProgramFiles") / "Windows Defender").is_dir()
    assert winapi.known_folder("ProgramData").is_dir()
    assert winapi.user_profile().is_dir()
    assert winapi.current_user().split("\\")[-1]


def test_embedded_signature_chain():
    python = getattr(sys, "_base_executable", sys.executable)
    sig = authenticode.signature(python)
    assert sig.status == "signed", sig
    assert sig.subject
    assert sig.thumbprints and all(len(t) == 64 for t in sig.thumbprints)


def test_embedded_signature_of_unsigned_file(tmp_path):
    fake = tmp_path / "fake.exe"
    fake.write_bytes(b"MZ" + b"\x00" * 1022)
    assert authenticode.signature(str(fake)).status != "signed"


@needs_admin
def test_secure_folder(tmp_path):
    import _winapi

    folder = tmp_path / "updates"
    winapi.secure_folder(folder)
    access = security.write_access(str(folder))
    assert access[0]["owner"] and access[0]["sid"] == "S-1-5-32-544"
    assert {a["sid"] for a in access[1:]} <= {"S-1-5-18", "S-1-5-32-544"}
    target = tmp_path / "target"
    target.mkdir()
    _winapi.CreateJunction(str(target), str(tmp_path / "junction"))
    with pytest.raises(OSError, match="link"):
        winapi.secure_folder(tmp_path / "junction")


def _list_or_missing(collect):
    try:
        found = collect()
    except wmi.WmiError:
        return None
    assert isinstance(found, list)
    return found


def test_hardening_collectors():
    for collect in (security._tamper, security._smb1, security._bitlocker):
        _list_or_missing(collect)
    profiles = security._net_profiles()
    assert all(p["category"] in ("Public", "Private", "Domain") for p in profiles)
    [guest] = security._guest()
    assert isinstance(guest["enabled"], bool)
    updates = security._updates()
    assert all(u["days"] >= 0 for u in updates)
    assert security._rdp_users() is not None
    registry = security.read_registry()
    assert registry["uac"].get("EnableLUA") in (0, 1, None)
    assert isinstance(registry["lsa"], dict)
