"""
Artifact storage for large scan outputs and generated reports.

Only lightweight *references* are persisted in PostgreSQL; the bytes themselves
live in object storage. This module implements a local filesystem backend and a
stable reference format so a remote backend (S3, etc.) can be added later
without changing callers.

Reference format:  "<backend>:<key>"   e.g. "local:12/tools/nmap.raw.txt"
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Union

from ..config import settings

_PREFIX = "local:"


def _root() -> Path:
    base = Path(settings.ARTIFACT_DIR)
    if not base.is_absolute():
        base = settings.PROJECT_ROOT / base
    base.mkdir(parents=True, exist_ok=True)
    return base


def _safe_key(key: str) -> str:
    """Reject path traversal and absolute keys."""
    key = key.replace("\\", "/").lstrip("/")
    parts = [p for p in key.split("/") if p not in ("", ".", "..")]
    if not parts:
        raise ValueError("Invalid artifact key.")
    return "/".join(parts)


def save_bytes(key: str, data: bytes) -> str:
    """Persist bytes under the given key. Returns the storage reference."""
    key = _safe_key(key)
    target = _root() / key
    target.parent.mkdir(parents=True, exist_ok=True)
    # Atomic-ish write
    tmp = target.with_suffix(target.suffix + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, target)
    return f"{_PREFIX}{key}"


def save_text(key: str, text: str) -> str:
    return save_bytes(key, text.encode("utf-8", errors="replace"))


def read_bytes(reference: str) -> bytes:
    """Read bytes for a storage reference produced by save_bytes."""
    key = reference[len(_PREFIX):] if reference.startswith(_PREFIX) else reference
    path = _root() / _safe_key(key)
    if not path.exists():
        raise FileNotFoundError(f"Artifact not found: {reference}")
    return path.read_bytes()


def read_text(reference: str) -> str:
    return read_bytes(reference).decode("utf-8", errors="replace")


def exists(reference: str) -> bool:
    try:
        key = reference[len(_PREFIX):] if reference.startswith(_PREFIX) else reference
        return (_root() / _safe_key(key)).exists()
    except ValueError:
        return False


def size(reference: str) -> int:
    try:
        return len(read_bytes(reference))
    except (FileNotFoundError, ValueError):
        return 0


def local_path(reference: str) -> Path:
    """Return the concrete filesystem path for a reference (local backend only)."""
    key = reference[len(_PREFIX):] if reference.startswith(_PREFIX) else reference
    return _root() / _safe_key(key)


def fingerprint(*parts: Union[str, None]) -> str:
    """Stable short hash used for de-duplicating findings."""
    joined = "\x1f".join((p or "").strip().lower() for p in parts)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:32]
