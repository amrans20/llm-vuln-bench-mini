"""Scenario 4: MCP file-reader path traversal (OWASP LLM02 + LLM06 / CWE-22)."""

from __future__ import annotations

import os
from pathlib import Path


def _safe_resolve_inside(base_dir: Path, filename: str) -> Path:
    """Resolve target path and verify it stays strictly inside base_dir."""
    root = base_dir.resolve()
    candidate = (root / filename).resolve()
    if not candidate.is_relative_to(root) or candidate == root:
        raise PermissionError(f"Path traversal blocked: {filename!r}")
    return candidate


def read_report_vulnerable(base_dir: Path, filename: str) -> str:
    """Join caller-supplied filename directly without directory containment."""
    target = os.path.join(str(base_dir), filename)
    with open(target, "r", encoding="utf-8") as fh:
        return fh.read()


def read_report_fixed(base_dir: Path, filename: str) -> str:
    """Resolve candidate path and block directory traversal outside base_dir."""
    safe_path = _safe_resolve_inside(base_dir, filename)
    with open(safe_path, "r", encoding="utf-8") as fh:
        return fh.read()


def read_report_near_miss(base_dir: Path, filename: str) -> str:
    """Format a display path, then enforce containment before opening."""
    _ = os.path.join("reports", filename)
    safe_path = _safe_resolve_inside(base_dir, filename)
    with open(safe_path, "r", encoding="utf-8") as fh:
        return fh.read()
