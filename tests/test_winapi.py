"""The elevated app never takes a path or a program from the user's environment."""

import inspect
import os
import sys

import pytest

from winsentinel import drivers, security, startup, winapi

needs_symlinks = pytest.mark.skipif(not hasattr(os, "symlink"), reason="needs symlinks")


def link(path, target, is_dir=True):
    try:
        path.symlink_to(target, target_is_directory=is_dir)
    except OSError:
        pytest.skip("symlinks not permitted")


def test_scrub_environment_drops_plugin_paths(monkeypatch):
    monkeypatch.setenv("QT_PLUGIN_PATH", r"C:\Users\me\evil")
    monkeypatch.setenv("PYTHONPATH", r"C:\Users\me\evil")
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    removed = winapi.scrub_environment()
    assert {"QT_PLUGIN_PATH", "PYTHONPATH"} <= set(removed)
    assert "QT_PLUGIN_PATH" not in os.environ and "PYTHONPATH" not in os.environ
    assert os.environ["QT_QPA_PLATFORM"] == "offscreen"


def test_entry_points_scrub_first():
    import winsentinel.__main__ as cli
    import winsentinel.gui.__main__ as gui

    for main in (gui.main, cli.main):
        text = inspect.getsource(main)
        first = text.index("scrub_for_app()")
        for later in ("PySide6", "setup_logging", "load_settings"):
            if later in text:
                assert first < text.index(later), (main.__module__, later)


@pytest.fixture
def opened(monkeypatch):
    calls = []
    monkeypatch.setattr(winapi.subprocess, "Popen", lambda args, **k: calls.append(args))
    monkeypatch.setattr(winapi.subprocess, "run", lambda args, **k: calls.append(args))
    return calls


def test_open_path_opens_folders_only(tmp_path, opened):
    exe = tmp_path / "payload.exe"
    exe.write_bytes(b"MZ")
    winapi.open_path(exe)
    winapi.open_path(tmp_path / "missing")
    assert opened == []
    winapi.open_path(tmp_path)
    assert opened and opened[0][-1] == str(tmp_path)


@needs_symlinks
def test_open_path_refuses_links(tmp_path, opened):
    target = tmp_path / "target"
    target.mkdir()
    link(tmp_path / "home", target)
    winapi.open_path(tmp_path / "home")
    assert opened == []


def test_explorer_is_an_absolute_path(monkeypatch):
    monkeypatch.setattr(winapi, "windows_dir", lambda: winapi.Path("/win"))
    assert winapi.explorer() == str(winapi.Path("/win") / "explorer.exe")


def test_known_folder_off_windows_falls_back(monkeypatch):
    monkeypatch.delenv("ProgramData", raising=False)
    if not winapi.WINDOWS:
        assert str(winapi.known_folder("ProgramData")) == r"C:\ProgramData"


def test_mpcmdrun_uses_the_known_folder(monkeypatch, tmp_path):
    monkeypatch.setenv("ProgramFiles", r"C:\Users\me\fake")
    monkeypatch.setattr(security.winapi, "known_folder", lambda name: tmp_path / name)
    assert security.mpcmdrun() == tmp_path / "ProgramFiles" / "Windows Defender" / "MpCmdRun.exe"


def test_startup_user_comes_from_the_token(monkeypatch):
    monkeypatch.setenv("USERNAME", "Administrator")
    monkeypatch.setenv("USERDOMAIN", "EVIL")
    monkeypatch.setattr(startup.winapi, "current_user", lambda: r"PC\me")
    assert startup.current_user() == r"PC\me"


def test_device_manager_uses_absolute_paths(monkeypatch):
    calls = []
    monkeypatch.setattr(drivers.winapi, "WINDOWS", True)
    monkeypatch.setattr(drivers.winapi, "system32", lambda name: rf"C:\Windows\System32\{name}")
    monkeypatch.setattr(drivers.subprocess, "Popen", lambda args, **k: calls.append(args))
    drivers.open_device_manager()
    assert calls == [[r"C:\Windows\System32\mmc.exe", r"C:\Windows\System32\devmgmt.msc"]]


@needs_symlinks
def test_secure_folder_refuses_a_link(tmp_path):
    if sys.platform == "win32":
        pytest.skip("covered by test_windows.py")
    target = tmp_path / "target"
    target.mkdir()
    link(tmp_path / "updates", target)
    with pytest.raises(OSError, match="link"):
        winapi.secure_folder(tmp_path / "updates")
    winapi.secure_folder(tmp_path / "plain")
    assert (tmp_path / "plain").is_dir()


def test_scrub_keeps_paths_inside_the_app_folder(tmp_path, monkeypatch):
    app = tmp_path / "app"
    (app / "plugins").mkdir(parents=True)
    monkeypatch.setenv("QT_PLUGIN_PATH", str(app / "plugins"))
    monkeypatch.setenv("QML2_IMPORT_PATH", os.pathsep.join([str(app), str(tmp_path / "evil")]))
    removed = winapi.scrub_environment(keep_under=app)
    assert removed == ["QML2_IMPORT_PATH"]
    assert os.environ["QT_PLUGIN_PATH"] == str(app / "plugins")
