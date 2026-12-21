"""Plaintext secret scan of the folders the user lists (``secret_scan_folders``).

Reports *where* a likely secret is (file, line numbers, kind of secret), never the
secret itself: a match is reduced to its kind before it leaves ``scan_text()``, and
nothing here logs file contents. Read-only, and capped in file size and file count.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from winsentinel.report import Context

logger = logging.getLogger(__name__)

MAX_FILE_BYTES = 1024 * 1024
MAX_FILES = 5000
SNIFF_BYTES = 4096
SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "env",
    ".tox",
    ".nox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "site-packages",
}
CONFIG_SUFFIXES = {
    ".env",
    ".ini",
    ".cfg",
    ".conf",
    ".config",
    ".properties",
    ".toml",
    ".yaml",
    ".yml",
    ".txt",
}

ENV_FILE = ".env file"
PREFIXES = (
    (re.compile(r"(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{20,}"), "API key (sk-)"),
    (re.compile(r"(?<![A-Za-z0-9_])ghp_[A-Za-z0-9]{36}"), "GitHub token (ghp_)"),
    (re.compile(r"(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{22,}"), "GitHub token (github_pat_)"),
    (re.compile(r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![0-9A-Z])"), "AWS access key (AKIA)"),
    (re.compile(r"(?<![A-Za-z0-9])xox[abposr]-[A-Za-z0-9-]{10,}"), "Slack token (xox)"),
)
_NAME = r"[A-Za-z0-9_.-]*?(?P<what>api[_-]?key|token|secret|passw(?:or)?d)"
QUOTED = re.compile(_NAME + r"[\"']?\s*[:=]\s*(?P<q>[\"'])(?P<value>[^\"'\s]{8,})(?P=q)", re.I)
BARE = re.compile(r"^\s*(?:export\s+)?" + _NAME + r"\s*[:=]\s*(?P<value>[^\s\"'#;]{8,})\s*$", re.I)
PLACEHOLDER = re.compile(
    r"^(?:\$\{?|%|<|\{\{)|^(?:x+|\*+|changeme|change_me|your[_-].*|example.*|placeholder|"
    r"none|null|true|false)$",
    re.I,
)


@dataclass
class SecretHit:
    """A likely secret: the file, the kind and the line numbers. Never the value."""

    path: str
    kind: str
    lines: list[int] = field(default_factory=list)


def _kind_of(what: str) -> str:
    w = what.lower().replace("-", "_")
    if w in ("apikey", "api_key"):
        return "api_key assignment"
    if w.startswith("pass"):
        return "password assignment"
    return f"{w} assignment"


def is_env_file(name: str) -> bool:
    n = name.lower()
    return n == ".env" or n.startswith(".env.") or n.endswith(".env")


def scan_text(text: str, name: str) -> dict[str, list[int]]:
    """{kind: line numbers} of likely secrets in a file's text."""
    found: dict[str, list[int]] = {}
    config = is_env_file(name) or Path(name).suffix.lower() in CONFIG_SUFFIXES
    for number, line in enumerate(text.splitlines(), 1):
        kinds: set[str] = set()
        for pattern, kind in PREFIXES:
            if pattern.search(line):
                kinds.add(kind)
        for m in QUOTED.finditer(line):
            if not PLACEHOLDER.search(m.group("value")):
                kinds.add(_kind_of(m.group("what")))
        bare = BARE.search(line) if config else None
        if bare and not PLACEHOLDER.search(bare.group("value")):
            kinds.add(_kind_of(bare.group("what")))
        for kind in kinds:
            found.setdefault(kind, []).append(number)
    if is_env_file(name):
        assigned = [
            n
            for n, line in enumerate(text.splitlines(), 1)
            if "=" in line and not line.lstrip().startswith("#") and line.split("=", 1)[1].strip()
        ]
        if assigned:
            found[ENV_FILE] = assigned
    return found


def _skip_dir(path: Path) -> bool:
    if path.name.lower() in SKIP_DIRS or path.is_symlink() or path.is_junction():
        return True
    return (path / "pyvenv.cfg").is_file()


def iter_files(folders: Iterable[str], max_files: int = MAX_FILES) -> Iterator[str]:
    """Regular files under ``folders`` (no links or junctions, VCS, virtualenv or
    node_modules), at most ``max_files`` in all."""
    count = 0
    for folder in folders:
        for root, dirs, files in Path(folder).walk(follow_symlinks=False):
            dirs[:] = sorted(d for d in dirs if not _skip_dir(root / d))
            for name in sorted(files):
                path = root / name
                if path.is_symlink() or not path.is_file():
                    continue
                if count >= max_files:
                    return
                count += 1
                yield str(path)


def read_text(path: str, max_bytes: int = MAX_FILE_BYTES) -> str | None:
    """The file's text, or None when it is too big, binary or unreadable."""
    try:
        file = Path(path)
        if file.stat().st_size > max_bytes:
            return None
        with file.open("rb") as f:
            data = f.read(max_bytes + 1)
    except OSError:
        return None
    if b"\x00" in data[:SNIFF_BYTES]:
        return None
    return data.decode("utf-8", errors="replace")


def scan_folders(
    folders: Iterable[str],
    ctx: Context | None = None,
    max_files: int = MAX_FILES,
    max_bytes: int = MAX_FILE_BYTES,
) -> tuple[list[SecretHit], list[str]]:
    """Likely secrets in ``folders`` and the error lines (a missing folder)."""
    hits: list[SecretHit] = []
    errors: list[str] = []
    existing = []
    for folder in folders:
        if Path(folder).is_dir():
            existing.append(folder)
        else:
            errors.append(f"secret scan: folder not found: {folder}")
    if ctx is not None and existing:
        ctx.progress(f"Looking for plaintext secrets in {len(existing)} folder(s)...")
    for i, path in enumerate(iter_files(existing, max_files)):
        if ctx is not None and i % 50 == 0:
            ctx.check()
        text = read_text(path, max_bytes)
        if text is None:
            continue
        for kind, lines in sorted(scan_text(text, Path(path).name).items()):
            hits.append(SecretHit(path, kind, lines))
    return hits, errors
