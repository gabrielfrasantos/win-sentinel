"""Small Windows helpers: admin check, elevation, hidden subprocesses, opening files.

The app runs elevated with the signed-in user's environment, and the user (or anything
running as the user, unelevated) can set environment variables in HKCU\\Environment.
So folders the app runs programs from or deletes in come from the system
(``windows_dir()``, ``known_folder()``, ``user_profile()``), never from %SystemRoot%,
%ProgramFiles%, %TEMP% and the like; ``scrub_environment()`` drops variables that
would make Qt or Python load code from elsewhere.

Every function degrades to something harmless off Windows so the pure logic stays
testable with mocks.
"""

from __future__ import annotations

import ctypes
import logging
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

WINDOWS = sys.platform == "win32"
CREATE_NO_WINDOW = 0x08000000
CREATE_BREAKAWAY_FROM_JOB = 0x01000000
DETACHED_PROCESS = 0x00000008


def no_window() -> dict[str, Any]:
    """Popen kwargs that keep a console program from flashing a window."""
    return {"creationflags": CREATE_NO_WINDOW} if WINDOWS else {}


def is_admin() -> bool:
    if WINDOWS:
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except OSError:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def relaunch_as_admin(args: list[str]) -> bool:
    """Start this program again elevated (UAC prompt). True if the prompt was accepted."""
    if not WINDOWS:
        return False
    if getattr(sys, "frozen", False):
        program, params = sys.executable, args
    else:
        program, params = sys.executable, ["-m", "winsentinel.gui", *args]
    rc = ctypes.windll.shell32.ShellExecuteW(
        None, "runas", program, subprocess.list2cmdline(params), None, 1
    )
    return int(rc) > 32


def windows_dir() -> Path:
    """The real Windows folder (GetSystemWindowsDirectoryW), whatever %SystemRoot% says."""
    if WINDOWS:
        buf = ctypes.create_unicode_buffer(260)
        if ctypes.windll.kernel32.GetSystemWindowsDirectoryW(buf, len(buf)):
            return Path(buf.value)
    return Path(os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows")


def system_root() -> Path:
    return windows_dir()


def system32(name: str) -> str:
    """Full path of a System32 program (never resolved through PATH) when on Windows."""
    if not WINDOWS:
        return name
    return str(windows_dir() / "System32" / name)


KNOWN_FOLDERS = {
    "ProgramFiles": "{905E63B6-C1BF-494E-B29C-65B732D3D21A}",
    "ProgramData": "{62AB5D82-FDC1-4DC3-A9DD-070D1D495D97}",
}
_FALLBACK = {"ProgramFiles": r"C:\Program Files", "ProgramData": r"C:\ProgramData"}


def known_folder(name: str) -> Path:
    """ProgramFiles or ProgramData from SHGetKnownFolderPath (machine-wide settings only
    administrators can change), not from the environment."""
    if WINDOWS:
        from ctypes import wintypes

        guid = (ctypes.c_byte * 16)()
        ctypes.oledll.ole32.CLSIDFromString(KNOWN_FOLDERS[name], ctypes.byref(guid))
        out = wintypes.LPWSTR()
        ctypes.oledll.shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(out))
        try:
            return Path(str(out.value))
        finally:
            ctypes.windll.ole32.CoTaskMemFree(out)
    return Path(os.environ.get(name) or _FALLBACK[name])


PROFILE_LIST = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"


def _token_user() -> tuple[str, str, str]:
    """(SID, domain, name) of the account this process runs as, from its token."""
    import win32api
    import win32security

    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), 0x0008)
    sid = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
    name, domain, _ = win32security.LookupAccountSid(None, sid)
    return win32security.ConvertSidToStringSid(sid), str(domain), str(name)


def current_user() -> str:
    """DOMAIN\\user of this process (from its token, not %USERNAME%)."""
    if WINDOWS:
        _, domain, name = _token_user()
        return f"{domain}\\{name}" if domain else name
    import getpass

    return getpass.getuser()


def user_profile() -> Path:
    """This account's profile folder as Windows records it (HKLM ProfileList, which only
    administrators can change), not %USERPROFILE%."""
    if WINDOWS:
        import winreg

        sid = _token_user()[0]
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, f"{PROFILE_LIST}\\{sid}") as key:
            value, _ = winreg.QueryValueEx(key, "ProfileImagePath")
        return Path(_expand_system(str(value)))
    return Path.home()


def _expand_system(text: str) -> str:
    """Expand %SystemDrive% / %SystemRoot% from the real Windows folder (profile paths in
    the registry use them)."""
    root = str(windows_dir())
    drive = root[:2]
    for var, value in (("%SystemDrive%", drive), ("%SystemRoot%", root), ("%windir%", root)):
        text = text.replace(var, value).replace(var.upper(), value).replace(var.lower(), value)
    return text


UNSAFE_ENVIRONMENT = (
    "QT_PLUGIN_PATH",
    "QT_QPA_PLATFORM_PLUGIN_PATH",
    "QML_IMPORT_PATH",
    "QML2_IMPORT_PATH",
    "QT_QPA_GENERIC_PLUGINS",
    "QT_QUICK_BACKEND",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONSTARTUP",
    "PYTHONUSERBASE",
    "PYTHONINSPECT",
)


def _inside(value: str, root: Path) -> bool:
    entries = [e for e in value.split(os.pathsep) if e]
    try:
        return bool(entries) and all(Path(e).resolve().is_relative_to(root) for e in entries)
    except (OSError, ValueError):
        return False


def scrub_environment(keep_under: Path | None = None) -> list[str]:
    """Drop variables that make Qt or Python load plugins or code from a folder of the
    user's choosing (and pass that on to programs we start). A value that names only
    folders under ``keep_under`` (the packaged app's own folder, which the frozen
    runtime may point Qt at) is kept. Returns the names removed."""
    root = keep_under.resolve() if keep_under is not None else None
    removed = [
        name
        for name in UNSAFE_ENVIRONMENT
        if name in os.environ and not (root is not None and _inside(os.environ[name], root))
    ]
    for name in removed:
        del os.environ[name]
    return removed


def scrub_for_app() -> list[str]:
    """``scrub_environment`` for this process: a frozen app keeps paths inside its own
    install folder (writable only by administrators)."""
    frozen = bool(getattr(sys, "frozen", False))
    removed = scrub_environment(Path(sys.executable).parent if frozen else None)
    if removed:
        logger.warning("Ignoring environment variables: %s", ", ".join(removed))
    return removed


def run_hidden(args: list[str], timeout: float = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
        **no_window(),
    )


def is_reparse_point(path: Path | str) -> bool:
    """A symlink, junction or other reparse point (never follows it)."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT) or stat.S_ISLNK(st.st_mode)


FILE_ATTRIBUTE_REPARSE_POINT = 0x400
FILE_ATTRIBUTE_DIRECTORY = 0x10
FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000


_PRIVILEGES = ("SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege")


def _enable_privileges(names: tuple[str, ...]) -> None:
    import win32api
    import win32security

    token = win32security.OpenProcessToken(
        win32api.GetCurrentProcess(),
        win32security.TOKEN_ADJUST_PRIVILEGES | win32security.TOKEN_QUERY,
    )
    try:
        win32security.AdjustTokenPrivileges(
            token,
            False,
            [
                (win32security.LookupPrivilegeValue(None, n), win32security.SE_PRIVILEGE_ENABLED)
                for n in names
            ],
        )
    finally:
        token.Close()


def secure_folder(path: Path) -> None:
    """Create ``path`` (its parent must exist) and make it owned by Administrators with a
    protected DACL: SYSTEM and Administrators full control, inherited by its contents,
    nothing for anyone else, even if a standard user created the folder first.

    The folder is opened without following reparse points and held open, without
    delete sharing, while it is checked and changed, so it can't be swapped for a
    junction in between. Raises OSError if it is a link, not a folder, or can't be
    secured (the app is not elevated)."""
    path.mkdir(exist_ok=True)
    if not WINDOWS:
        if is_reparse_point(path) or not path.is_dir():
            raise OSError(f"{path} is a link or not a folder")
        return
    import ntsecuritycon as con
    import win32con
    import win32file
    import win32security

    try:
        _enable_privileges(_PRIVILEGES)
        handle = win32file.CreateFile(
            str(path),
            con.READ_CONTROL | con.WRITE_DAC | con.WRITE_OWNER,
            win32con.FILE_SHARE_READ | win32con.FILE_SHARE_WRITE,
            None,
            win32con.OPEN_EXISTING,
            win32con.FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
        try:
            attrs = win32file.GetFileInformationByHandle(handle)[0]
            if attrs & FILE_ATTRIBUTE_REPARSE_POINT or not attrs & FILE_ATTRIBUTE_DIRECTORY:
                raise OSError(f"{path} is a link or not a folder")
            admins = win32security.CreateWellKnownSid(
                win32security.WinBuiltinAdministratorsSid, None
            )
            system = win32security.CreateWellKnownSid(win32security.WinLocalSystemSid, None)
            dacl = win32security.ACL()
            inherit = con.OBJECT_INHERIT_ACE | con.CONTAINER_INHERIT_ACE
            for sid in (system, admins):
                dacl.AddAccessAllowedAceEx(
                    win32security.ACL_REVISION, inherit, con.FILE_ALL_ACCESS, sid
                )
            win32security.SetSecurityInfo(
                handle,
                win32security.SE_FILE_OBJECT,
                win32security.OWNER_SECURITY_INFORMATION
                | win32security.DACL_SECURITY_INFORMATION
                | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
                admins,
                None,
                dacl,
                None,
            )
        finally:
            handle.Close()
    except OSError:
        raise
    except Exception as e:  # pywintypes.error
        raise OSError(f"could not secure {path}: {e}") from e


def explorer() -> str:
    return str(windows_dir() / "explorer.exe")


def open_path(path: Path | str) -> None:
    """Open a folder in Explorer. Only real folders: never a file (that would run it,
    elevated) and never a link."""
    p = Path(path)
    if not p.is_dir() or is_reparse_point(p):
        logger.warning("Not opening %s: not a plain folder", p)
        return
    try:
        if WINDOWS:
            subprocess.Popen([explorer(), str(p)])
        elif sys.platform == "darwin":
            subprocess.run(["open", str(path)], check=False)
        else:
            subprocess.run(["xdg-open", str(path)], check=False)
    except OSError as e:
        logger.warning("Could not open %s: %s", path, e)


def reveal(path: Path | str) -> None:
    """Show a file selected in Explorer (its folder elsewhere)."""
    p = Path(path)
    if WINDOWS and p.exists():
        subprocess.Popen([explorer(), f"/select,{p}"])
    else:
        open_path(p.parent if p.suffix else p)


def spawn_detached(args: list[str]) -> None:
    """Start a program that must outlive this one (the updater's installer).

    Breaking away from a job object keeps Task Scheduler (which started the app at
    logon) from taking the installer down with it; not every job allows that.
    """
    if not WINDOWS:
        subprocess.Popen(args, start_new_session=True)
        return
    try:
        subprocess.Popen(args, creationflags=DETACHED_PROCESS | CREATE_BREAKAWAY_FROM_JOB)
    except OSError:
        subprocess.Popen(args, creationflags=DETACHED_PROCESS)


def computer_name() -> str:
    """The NetBIOS computer name (GetComputerNameW; %COMPUTERNAME% can be set by the user)."""
    if WINDOWS:
        from ctypes import wintypes

        buf = ctypes.create_unicode_buffer(64)
        size = wintypes.DWORD(len(buf))
        if ctypes.windll.kernel32.GetComputerNameW(buf, ctypes.byref(size)):
            return buf.value
    import socket

    return socket.gethostname()
