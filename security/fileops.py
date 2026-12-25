"""Safe filesystem operations shared by client and server."""

from __future__ import annotations

import getpass
import os
import re
import secrets
import subprocess
import sys
from pathlib import Path

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


def sanitize_filename(name: str) -> str:
    """Reject path separators, control characters, and invalid filenames."""
    cleaned = _CONTROL_CHARS.sub("", name).strip()
    if (
        not cleaned
        or "/" in cleaned
        or "\\" in cleaned
        or cleaned in {".", ".."}
        or "\x00" in name
        or len(cleaned) > 255
    ):
        raise ValueError("Invalid filename")
    return cleaned


def restrict_file_permissions(path: Path) -> None:
    """Apply owner-only permissions to a sensitive file (best effort on Windows)."""
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    if sys.platform == "win32":
        try:
            user = os.environ.get("USERNAME") or getpass.getuser()
            subprocess.run(
                ["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:F"],
                check=False,
                capture_output=True,
                text=True,
                timeout=10,
            )
        except (OSError, subprocess.SubprocessError):
            pass


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """Write bytes to a temporary file, fsync, and atomically replace ``path``."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.{secrets.token_hex(6)}.tmp")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        restrict_file_permissions(tmp_path)
        os.replace(tmp_path, path)
    finally:
        tmp_path.unlink(missing_ok=True)


def ensure_within(base: Path, candidate: Path) -> Path:
    """Resolve ``candidate`` and verify it stays inside ``base``."""
    resolved_base = base.resolve()
    resolved = candidate.resolve()
    if not resolved.is_relative_to(resolved_base):
        raise ValueError("Path escapes permitted directory")
    return resolved
