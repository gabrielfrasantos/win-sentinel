"""Self-update from GitHub Releases.

``latest_release()`` reads the newest release; when it is newer, the GUI asks first,
then ``download()`` fetches the Windows installer and checks its SHA-256 against the
digest GitHub publishes for the asset (or the ``.sha256`` file attached next to it),
then its Authenticode signature against ``PINNED_SIGNERS``. A file that fails either
check is deleted, never run. ``launch_installer()`` checks the signature again and
starts the installer silently; it closes this app, replaces the files and starts it again.

The app runs elevated, so the installer is downloaded to the ProgramData updates folder,
which only SYSTEM and Administrators can write (``winapi.secure_folder``), never to the
user-writable ``%APPDATA%``: a standard user could otherwise swap the
verified file before it is launched.

Until a signing certificate is pinned, ``require_signed_updates`` (on by default) turns
in-app installs off with ``UNSIGNED_MESSAGE``.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from winsentinel import APP_NAME, REPO, __version__, authenticode, winapi
from winsentinel.report import Cancelled

logger = logging.getLogger(__name__)

RELEASES_API = f"https://api.github.com/repos/{REPO}/releases/latest"
INSTALLER_NAME = re.compile(rf"^{APP_NAME}-[\d.]+-windows-setup\.exe$")
_SHA256 = re.compile(r"\b[0-9a-fA-F]{64}\b")
CHUNK = 64 * 1024

_urlopen: Callable[..., Any] = urllib.request.urlopen


@dataclass(frozen=True)
class PinnedSigner:
    """A trusted installer signer: the signing certificate's display name (its CN) and
    the SHA-256 thumbprint of a certificate in its chain. Short-lived leaf certificates
    (Azure Trusted Signing renews them every few days) are pinned through their issuing
    CA's thumbprint plus the leaf subject."""

    subject: str
    thumbprint: str


# Empty until the project has a code-signing certificate; see README "Signed updates".
PINNED_SIGNERS: tuple[PinnedSigner, ...] = ()

UNSIGNED_MESSAGE = (
    "Updates require a signed installer, and this version has no signing certificate "
    "pinned yet, so it can't install updates itself. Download the new version from the "
    'release page, or turn off "Require a signed installer" in Settings to install '
    "with the SHA-256 check alone."
)

Verifier = Callable[[str], authenticode.Signature]


class UpdateError(RuntimeError):
    """The update could not be downloaded or failed verification."""


def signer_trusted(sig: authenticode.Signature, pins: tuple[PinnedSigner, ...]) -> bool:
    """A valid signature whose leaf subject and some chain thumbprint match one pin."""
    if sig.status != authenticode.SIGNED:
        return False
    chain = {t.lower() for t in sig.thumbprints}
    return any(
        sig.subject == pin.subject and pin.thumbprint.lower().replace(":", "") in chain
        for pin in pins
    )


def can_install(require_signed: bool, pins: tuple[PinnedSigner, ...] | None = None) -> bool:
    """Whether in-app install is possible under the signing policy."""
    return not require_signed or bool(PINNED_SIGNERS if pins is None else pins)


def updates_dir() -> Path:
    """``%ProgramData%\\win-sentinel\\updates``, both levels owned by Administrators and
    writable only by SYSTEM and Administrators. Raises OSError."""
    base = winapi.known_folder("ProgramData") / APP_NAME
    winapi.secure_folder(base)
    folder = base / "updates"
    winapi.secure_folder(folder)
    return folder


def check_signature(
    installer: Path,
    require_signed: bool,
    pins: tuple[PinnedSigner, ...] | None = None,
    verify: Verifier | None = None,
) -> None:
    """Raise UpdateError (after deleting the file) unless the policy is met."""
    if not require_signed:
        logger.warning("Signed installers not required: %s checked by SHA-256 only", installer)
        return
    pins = PINNED_SIGNERS if pins is None else pins
    sig = (verify or authenticode.signature)(str(installer))
    if signer_trusted(sig, pins):
        logger.info("%s is signed by %s (pinned)", installer.name, sig.subject)
        return
    installer.unlink(missing_ok=True)
    if sig.status != authenticode.SIGNED:
        raise UpdateError(f"the installer's signature is {sig.status}; it was deleted")
    raise UpdateError(
        f"the installer is signed by {sig.subject or 'an unknown signer'}, "
        "not by a pinned signer; it was deleted"
    )


@dataclass(frozen=True)
class Release:
    version: str
    page_url: str
    notes: str = ""
    installer_name: str = ""
    installer_url: str = ""
    size: int = 0
    sha256: str = ""
    checksum_url: str = ""

    @property
    def installable(self) -> bool:
        return bool(self.installer_url and (self.sha256 or self.checksum_url))


def parse_version(v: str) -> tuple[int, ...]:
    """'v1.2.3' or '1.2.3' -> (1, 2, 3); (0,) when unparseable."""
    try:
        return tuple(int(x) for x in v.strip().lstrip("v").split("."))
    except ValueError:
        return (0,)


def is_newer(release: Release, current: str = __version__) -> bool:
    return parse_version(release.version) > parse_version(current)


def parse_release(data: dict[str, Any]) -> Release | None:
    tag = str(data.get("tag_name") or "").lstrip("v")
    page = str(data.get("html_url") or "")
    if not tag or not page or data.get("draft") or data.get("prerelease"):
        return None
    assets = [a for a in data.get("assets") or [] if isinstance(a, dict)]
    installer = next((a for a in assets if INSTALLER_NAME.match(str(a.get("name")))), None)
    if installer is None:
        return Release(tag, page, str(data.get("body") or ""))
    name = str(installer["name"])
    digest = str(installer.get("digest") or "")
    checksum = next((a for a in assets if a.get("name") == f"{name}.sha256"), None)
    return Release(
        version=tag,
        page_url=page,
        notes=str(data.get("body") or ""),
        installer_name=name,
        installer_url=str(installer.get("browser_download_url") or ""),
        size=int(installer.get("size") or 0),
        sha256=digest.split(":", 1)[1].lower() if digest.startswith("sha256:") else "",
        checksum_url=str(checksum.get("browser_download_url") or "") if checksum else "",
    )


def _request(url: str, accept: str) -> urllib.request.Request:
    return urllib.request.Request(
        url, headers={"Accept": accept, "User-Agent": f"{APP_NAME}/{__version__}"}
    )


def latest_release(timeout: float = 10) -> Release | None:
    """The newest published release, or None. Raises OSError / ValueError on failure."""
    with _urlopen(_request(RELEASES_API, "application/vnd.github+json"), timeout=timeout) as resp:
        data = json.loads(resp.read())
    return parse_release(data) if isinstance(data, dict) else None


def expected_sha256(release: Release, timeout: float = 30) -> str:
    if release.sha256:
        return release.sha256
    if not release.checksum_url:
        raise UpdateError("the release publishes no checksum for its installer")
    with _urlopen(
        _request(release.checksum_url, "application/octet-stream"), timeout=timeout
    ) as resp:
        text = resp.read(4096).decode("ascii", "replace")
    m = _SHA256.search(text)
    if not m:
        raise UpdateError("unreadable checksum file")
    return m.group(0).lower()


def download(
    release: Release,
    on_progress: Callable[[int, int], None] | None = None,
    stop: threading.Event | None = None,
    dest: Path | None = None,
    timeout: float = 30,
    require_signed: bool = True,
    pins: tuple[PinnedSigner, ...] | None = None,
    verify: Verifier | None = None,
) -> Path:
    """Download and verify the installer; returns its path. Raises UpdateError,
    Cancelled (stop set) or OSError. The file is deleted unless every check passes."""
    if not release.installer_url:
        raise UpdateError("the release has no Windows installer")
    if not can_install(require_signed, pins):
        raise UpdateError(UNSIGNED_MESSAGE)
    if not INSTALLER_NAME.match(release.installer_name):
        raise UpdateError("unexpected installer name")
    expected = expected_sha256(release, timeout)
    folder = dest or updates_dir()
    clean_downloads(folder=folder)
    final = folder / release.installer_name
    part = final.with_name(final.name + ".part")
    digest = hashlib.sha256()
    done = 0
    try:
        with _urlopen(
            _request(release.installer_url, "application/octet-stream"), timeout=timeout
        ) as resp:
            total = int(resp.headers.get("Content-Length") or release.size or 0)
            part.unlink(missing_ok=True)
            with part.open("xb") as out:
                while chunk := resp.read(CHUNK):
                    if stop is not None and stop.is_set():
                        raise Cancelled
                    out.write(chunk)
                    digest.update(chunk)
                    done += len(chunk)
                    if on_progress is not None:
                        on_progress(done, total)
        actual = digest.hexdigest()
        if actual != expected:
            raise UpdateError(
                f"checksum mismatch (expected {expected[:12]}..., got {actual[:12]}...)"
            )
        part.replace(final)
    finally:
        part.unlink(missing_ok=True)
    try:
        check_signature(final, require_signed, pins, verify)
    except BaseException:
        final.unlink(missing_ok=True)
        raise
    logger.info("Downloaded %s (%d bytes, SHA-256 verified)", final.name, done)
    return final


def install_command(installer: Path) -> list[str]:
    log = installer.parent / "install.log"
    return [
        str(installer),
        "/SILENT",
        "/SUPPRESSMSGBOXES",
        "/NORESTART",
        "/CLOSEAPPLICATIONS",
        "/RELAUNCH=1",
        f"/LOG={log}",
    ]


def launch_installer(
    installer: Path,
    require_signed: bool = True,
    pins: tuple[PinnedSigner, ...] | None = None,
    verify: Verifier | None = None,
) -> None:
    """Check the signature again, then start the installer detached; the caller should
    quit right after. Raises UpdateError (file deleted) or OSError."""
    check_signature(installer, require_signed, pins, verify)
    logger.info("Starting the installer: %s", installer.name)
    winapi.spawn_detached(install_command(installer))


def clean_downloads(keep: Path | None = None, folder: Path | None = None) -> None:
    """Delete earlier installers and partial downloads: files with the installer's name
    only (a file link is unlinked, never followed; folders are left alone)."""
    folder = folder or updates_dir()
    try:
        entries = list(folder.iterdir())
    except OSError:
        return
    for old in entries:
        if keep is not None and old == keep:
            continue
        if not old.name.startswith(f"{APP_NAME}-") or "-windows-setup.exe" not in old.name:
            continue
        if old.is_dir():
            continue
        try:
            old.unlink()
        except OSError as e:
            logger.debug("Could not delete %s: %s", old, e)
