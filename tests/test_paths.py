"""The data folder belongs to the user while the app runs elevated: nothing in it, or in
the user's environment, may steer a write or a delete elsewhere."""

import datetime as dt
import os
import re
import time

import pytest

from winsentinel import capture, paths, report, settings, temperature

needs_symlinks = pytest.mark.skipif(not hasattr(os, "symlink"), reason="needs symlinks")


def link(path, target, is_dir=True):
    try:
        path.symlink_to(target, target_is_directory=is_dir)
    except OSError:
        pytest.skip("symlinks not permitted")


@pytest.fixture
def windows_home(tmp_path, monkeypatch):
    profile = tmp_path / "Users" / "me"
    monkeypatch.setattr(paths.sys, "platform", "win32")
    monkeypatch.setattr(paths.winapi, "user_profile", lambda: profile)
    monkeypatch.setenv("APPDATA", str(tmp_path / "evil"))
    monkeypatch.setenv(paths.HOME_ENV, str(tmp_path / "chosen"))
    return profile, tmp_path


def test_elevated_home_ignores_the_environment(windows_home, monkeypatch):
    profile, _ = windows_home
    monkeypatch.setattr(paths, "_env_allowed", lambda: False)
    assert paths.app_home() == profile / "AppData" / "Roaming" / "win-sentinel"


def test_unelevated_or_smoke_test_honors_win_sentinel_home(windows_home, monkeypatch):
    _, tmp_path = windows_home
    monkeypatch.setattr(paths, "_env_allowed", lambda: True)
    assert paths.app_home() == tmp_path / "chosen"
    monkeypatch.setattr(paths, "_env_allowed", lambda: False)
    assert paths.app_home(allow_env=True) == tmp_path / "chosen"


def test_env_allowed_only_when_not_elevated(monkeypatch):
    monkeypatch.setattr(paths.winapi, "WINDOWS", True)
    monkeypatch.setattr(paths.winapi, "is_admin", lambda: True)
    assert not paths._env_allowed()
    monkeypatch.setattr(paths.winapi, "is_admin", lambda: False)
    assert paths._env_allowed()


@needs_symlinks
def test_linked_data_folder_is_refused(home, tmp_path):
    target = tmp_path / "System32"
    target.mkdir()
    home.mkdir(parents=True, exist_ok=True)
    link(home / "reports", target)
    with pytest.raises(OSError, match="link"):
        paths.reports_dir()
    with pytest.raises(OSError, match="link"):
        report.save_report(report.Report("security", "Security", "body", report.OK))
    assert list(target.iterdir()) == []


@needs_symlinks
def test_linked_home_is_refused(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    link(tmp_path / "home2", target)
    paths.set_home(tmp_path / "home2")
    with pytest.raises(OSError, match="link"):
        settings.save_settings({"check_updates": False})
    assert list(target.iterdir()) == []


def old(path, days=400):
    path.write_text("x")
    stamp = time.time() - days * 86400
    os.utime(path, (stamp, stamp))
    return path


def test_prune_deletes_only_the_apps_own_files(tmp_path):
    mine = old(tmp_path / "20250101-120000-security.txt")
    notes = old(tmp_path / "notes.txt")
    fresh = tmp_path / "20260101-120000-security.txt"
    fresh.write_text("x")
    n = paths.prune(tmp_path, report.REPORT_NAME, lambda e: e.stat().st_mtime < time.time() - 1)
    assert n == 1 and not mine.exists() and notes.exists()
    (tmp_path / "20250101-120000-x.txt").mkdir()
    assert paths.prune(tmp_path, re.compile(r".*"), lambda e: True) == 2
    assert sorted(p.name for p in tmp_path.iterdir()) == ["20250101-120000-x.txt"]


@needs_symlinks
def test_prune_never_follows_a_link(tmp_path):
    precious = old(tmp_path / "precious.txt")
    folder = tmp_path / "reports"
    folder.mkdir()
    link(folder / "20250101-120000-security.txt", precious, is_dir=False)
    assert paths.prune(folder, report.REPORT_NAME, lambda e: True) == 0
    assert precious.exists()


@needs_symlinks
def test_create_replaces_a_planted_link(tmp_path):
    precious = tmp_path / "precious.txt"
    precious.write_text("keep")
    planted = tmp_path / "settings.tmp"
    link(planted, precious, is_dir=False)
    with paths.create(planted) as f:
        f.write("new")
    assert precious.read_text() == "keep"
    assert planted.read_text() == "new" and not planted.is_symlink()


def test_create_breaks_a_hard_link(tmp_path):
    precious = tmp_path / "precious.csv"
    precious.write_text("keep")
    planted = tmp_path / "temp_20260101.csv"
    try:
        os.link(precious, planted)
    except OSError:
        pytest.skip("hard links not permitted")
    with paths.create(planted, append=True) as f:
        f.write("new")
    assert precious.read_text() == "keep"
    with paths.create_binary(planted) as f:
        f.write(b"bin")
    assert precious.read_text() == "keep"


def test_writers_use_the_safe_helpers(home):
    saved = report.save_report(report.Report("security", "Security", "body", report.OK))
    assert saved.read_text(encoding="utf-8").strip().endswith("body")
    assert report.REPORT_NAME.fullmatch(saved.name)
    assert capture.CAPTURE_NAME.fullmatch("capture-20260101-120000.pcap")
    assert temperature.CSV_NAME.fullmatch(temperature.csv_path(dt.date(2026, 1, 1)).name)
    settings.save_settings({"check_updates": False})
    assert settings.load_settings()["check_updates"] is False


def test_temperature_prune_keeps_other_csv_files(home):
    folder = paths.temperature_dir()
    old(folder / "temp_20200101.csv")
    other = old(folder / "temp_backup.csv")
    temperature.prune_logs(dt.datetime(2026, 1, 1))
    assert sorted(p.name for p in folder.iterdir()) == [other.name]


def test_report_file_names_carry_the_computer_name(home, monkeypatch):
    when = dt.datetime(2026, 12, 21, 9, 30)
    r = report.Report("security", "Security", "body", report.OK, created=when)
    assert report.report_name(r, "HOSTPC") == "20261221-093000-HOSTPC-security.txt"
    assert report.report_name(r, "my pc/../x") == "20261221-093000-my_pc_x-security.txt"
    monkeypatch.setattr(report.winapi, "computer_name", lambda: "LAPTOP")
    saved = report.save_report(r)
    assert saved.name == "20261221-093000-LAPTOP-security.txt"
    assert report.REPORT_NAME.fullmatch(saved.name)
    assert report.REPORT_NAME.fullmatch("20250101-120000-security.txt")  # older name, still pruned
