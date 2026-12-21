"""Where win-sentinel keeps its files, and logging setup.

Everything lives in one per-user folder, ``%APPDATA%\\win-sentinel`` on Windows
(``$XDG_DATA_HOME/win-sentinel`` elsewhere); ``WIN_SENTINEL_HOME`` overrides it.
The install folder is never written to.

    settings.json        what the GUI saves (schedules, email account, thresholds)
    state.json           bookkeeping (last runs, known network devices)
    win-sentinel.log     rotating log
    reports/             one text report per run
    temperature/         temp_YYYYMMDD.csv sensor log
    captures/            packet captures

Downloaded installers go to an administrators-only folder instead (``updater``).

The app runs elevated but this folder belongs to the user, so code running as the
user unelevated can change anything in it. Hence:

* on Windows the folder comes from the profile path Windows records in HKLM, not
  from ``%APPDATA%``; ``WIN_SENTINEL_HOME`` is honored only when the process is not
  elevated, or for ``--smoke-test`` (``app_home(allow_env=True)``);
* a folder that is a symlink or junction (anywhere from the profile down) is refused,
  so writes and pruning can't be redirected elsewhere on the disk;
* pruning deletes only plain files with the app's own names (``prune``), and files are
  created fresh (``create``), so a planted link is replaced, never written through.
"""

from __future__ import annotations

import logging
import os
import re
import sys
from collections.abc import Callable
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import BinaryIO, TextIO

from winsentinel import APP_NAME, winapi

FROZEN = bool(getattr(sys, "frozen", False))
HOME_ENV = "WIN_SENTINEL_HOME"

logger = logging.getLogger("winsentinel")

_home: Path | None = None
_trusted_base: Path | None = None


def _env_allowed() -> bool:
    return not winapi.WINDOWS or not winapi.is_admin()


def _roaming() -> Path:
    """The user's roaming AppData from the profile path in HKLM (``%APPDATA%`` is
    whatever the user's environment says)."""
    try:
        return winapi.user_profile() / "AppData" / "Roaming"
    except OSError as e:
        logger.warning("Profile folder unreadable (%s); using %%APPDATA%%", e)
        return Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming")


def app_home(allow_env: bool | None = None) -> Path:
    """The data folder for this user. ``WIN_SENTINEL_HOME`` overrides it only when
    ``allow_env`` (default: not running elevated on Windows)."""
    global _trusted_base
    allow = _env_allowed() if allow_env is None else allow_env
    if allow and os.environ.get(HOME_ENV):
        _trusted_base = None
        return Path(os.environ[HOME_ENV]).expanduser()
    if sys.platform == "win32":
        base = _roaming()
        _trusted_base = base.parent.parent
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
        _trusted_base = Path.home()
    else:
        base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
        _trusted_base = None
    return base / APP_NAME


def home() -> Path:
    global _home
    if _home is None:
        _home = app_home()
    return _home


def set_home(path: Path | None) -> None:
    """Point every data file somewhere else (tests, ``--smoke-test``); None goes back to
    ``app_home()``."""
    global _home, _trusted_base
    _home = path
    if path is not None:
        _trusted_base = None


def check_no_links(path: Path) -> None:
    """Raise OSError if ``path`` or a folder above it, up to the profile folder (or up to
    the data folder, for a custom one), is a symlink or junction."""
    top = home()
    stop = _trusted_base if _trusted_base is not None and top.is_relative_to(_trusted_base) else top
    current = path
    while True:
        if winapi.is_reparse_point(current):
            raise OSError(f"{current} is a link or junction; refusing to use it")
        if current == stop or current.parent == current or not current.is_relative_to(stop):
            return
        current = current.parent


def ensure_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    check_no_links(path)
    return path


def _dir(name: str) -> Path:
    return ensure_dir(home() / name)


def _fresh(path: Path, append: bool) -> None:
    check_no_links(path.parent)
    if winapi.is_reparse_point(path) or _hard_linked(path) or (not append and path.exists()):
        path.unlink()


def create(path: Path, append: bool = False) -> TextIO:
    """Open a data file for writing (UTF-8 text) after checking its folder. A link at
    ``path`` is removed first, and unless ``append`` the file is always created new, so
    nothing is ever written through a symlink or hard link."""
    _fresh(path, append)
    return path.open("a" if append else "x", encoding="utf-8")


def create_binary(path: Path) -> BinaryIO:
    """``create`` for a new binary file."""
    _fresh(path, append=False)
    return path.open("xb")


def _hard_linked(path: Path) -> bool:
    try:
        return path.stat(follow_symlinks=False).st_nlink > 1
    except OSError:
        return False


def prune(folder: Path, name: re.Pattern[str], expired: Callable[[os.DirEntry[str]], bool]) -> int:
    """Delete plain files in ``folder`` whose whole name matches ``name`` and that
    ``expired`` selects. Links, folders and other names are left alone. Returns the count."""
    try:
        check_no_links(folder)
        entries = list(os.scandir(folder))
    except OSError as e:
        logger.debug("Not pruning %s: %s", folder, e)
        return 0
    removed = 0
    for entry in entries:
        try:
            if not name.fullmatch(entry.name) or not entry.is_file(follow_symlinks=False):
                continue
            if winapi.is_reparse_point(entry.path) or not expired(entry):
                continue
            Path(entry.path).unlink()
            removed += 1
        except OSError as e:
            logger.debug("Could not prune %s: %s", entry.path, e)
    return removed


def settings_file() -> Path:
    return home() / "settings.json"


def state_file() -> Path:
    return home() / "state.json"


def log_file() -> Path:
    return home() / f"{APP_NAME}.log"


def reports_dir() -> Path:
    return _dir("reports")


def temperature_dir() -> Path:
    return _dir("temperature")


def captures_dir() -> Path:
    return _dir("captures")


def setup_logging(level: int = logging.INFO) -> Path:
    """Rotating log file plus the console when there is one (the windowed exe has none)."""
    path = log_file()
    if logger.handlers:
        return path
    ensure_dir(path.parent)
    for name in [path, *(path.with_name(f"{path.name}.{i}") for i in range(1, 4))]:
        if winapi.is_reparse_point(name):
            name.unlink()
    fmt = logging.Formatter("[%(asctime)s] %(levelname)s %(message)s", "%Y-%m-%d %H:%M:%S")
    handlers: list[logging.Handler] = [
        RotatingFileHandler(path, maxBytes=2_000_000, backupCount=3, encoding="utf-8")
    ]
    if sys.stdout is not None:
        handlers.append(logging.StreamHandler(sys.stdout))
    for handler in handlers:
        handler.setFormatter(fmt)
        logger.addHandler(handler)
    logger.setLevel(level)
    return path
