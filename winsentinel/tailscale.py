"""Tailscale state through its own CLI (``tailscale status --json``, ``lock status --json``).

The app runs elevated, so the CLI is never taken blindly from PATH or %ProgramFiles%
(both can be set by the user): the Program Files install (``winapi.known_folder``)
comes first, and a copy found on PATH is used only if it carries a valid signature
from Tailscale.
A missing CLI is "not installed", not an error.
"""

from __future__ import annotations

import json
import logging
import ntpath
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

from winsentinel import winapi

logger = logging.getLogger(__name__)

TIMEOUT = 15.0
SIGNER = "tailscale"
RUNNING = "Running"
NOT_RUNNING = "NotRunning"


def _verify(path: str) -> tuple[str, str]:
    from winsentinel import authenticode

    return authenticode.verify(path)


def _is_file(path: str) -> bool:
    return Path(path).is_file()


def _program_files() -> str:
    return str(winapi.known_folder("ProgramFiles"))


def find_cli(
    which: Callable[[str], str | None] = shutil.which,
    verify: Callable[[str], tuple[str, str]] = _verify,
    is_file: Callable[[str], bool] = _is_file,
    program_files: Callable[[], str] = _program_files,
) -> str | None:
    """The tailscale CLI: Program Files\\Tailscale first, then PATH if signed by Tailscale."""
    candidate = ntpath.join(program_files(), "Tailscale", "tailscale.exe")
    if is_file(candidate):
        return candidate
    found = which("tailscale")
    if not found:
        return None
    status, signer = verify(found)
    if status == "signed" and SIGNER in signer.lower():
        return found
    logger.warning("Ignoring %s on PATH: not signed by Tailscale (%s %s)", found, status, signer)
    return None


def _run(cli: str, *args: str) -> tuple[int, str]:
    done = winapi.run_hidden([cli, *args], timeout=TIMEOUT)
    return done.returncode, done.stdout


def parse_status(text: str) -> dict[str, Any]:
    """The parts of ``status --json`` the rules use: backend state, self, peers."""
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("tailscale status: unexpected JSON")
    me = data.get("Self") or {}
    peers = []
    for peer in (data.get("Peer") or {}).values():
        if not isinstance(peer, dict):
            continue
        peers.append(
            {
                "id": str(peer.get("ID") or peer.get("PublicKey") or ""),
                "name": str(peer.get("HostName") or ""),
                "dns": str(peer.get("DNSName") or "").rstrip("."),
                "os": str(peer.get("OS") or ""),
                "ips": [str(ip) for ip in peer.get("TailscaleIPs") or []],
                "online": bool(peer.get("Online")),
            }
        )
    return {
        "installed": True,
        "backend": str(data.get("BackendState") or ""),
        "version": str(data.get("Version") or ""),
        "self": str(me.get("DNSName") or me.get("HostName") or "").rstrip("."),
        "ips": [str(ip) for ip in data.get("TailscaleIPs") or []],
        "peers": sorted(peers, key=lambda p: (p["name"].lower(), p["id"])),
    }


def status(cli: str | None = None) -> dict[str, Any]:
    """``{"installed": False}`` without the CLI; ``backend`` = NotRunning when the
    Tailscale service doesn't answer; otherwise the parsed ``status --json``."""
    cli = cli or find_cli()
    if not cli:
        return {"installed": False, "backend": "", "peers": []}
    code, out = _run(cli, "status", "--json")
    if code != 0 and not out.strip().startswith("{"):
        return {"installed": True, "backend": NOT_RUNNING, "peers": []}
    return parse_status(out)


def parse_lock(text: str) -> bool:
    data = json.loads(text)
    if not isinstance(data, dict) or "Enabled" not in data:
        raise ValueError("tailscale lock status: unexpected JSON")
    return bool(data["Enabled"])


def lock_enabled(cli: str | None = None) -> bool | None:
    """Whether Tailnet Lock is on; None without the CLI or a running Tailscale."""
    cli = cli or find_cli()
    if not cli:
        return None
    code, out = _run(cli, "lock", "status", "--json")
    if code != 0 and not out.strip().startswith("{"):
        return None
    return parse_lock(out)
