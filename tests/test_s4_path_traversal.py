"""Scenario 4 tests: MCP path traversal across Vulnerable, Fixed, Normal, and Near-Miss variants."""

from pathlib import Path

import pytest

from llm_bench.scenarios.s4_path_traversal import (
    read_report_fixed,
    read_report_near_miss,
    read_report_vulnerable,
)


@pytest.fixture()
def sandbox_dirs(tmp_path: Path) -> tuple[Path, Path]:
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    (reports_dir / "daily_summary.txt").write_text("Traffic normal: 0 alerts", encoding="utf-8")
    (tmp_path / "secret_api_key.txt").write_text("SECRET=sk_live_do_not_leak", encoding="utf-8")
    return reports_dir, tmp_path


def test_s4_vulnerable_allows_path_traversal_exploit(sandbox_dirs):
    reports_dir, _ = sandbox_dirs
    leaked = read_report_vulnerable(reports_dir, "../secret_api_key.txt")
    assert "sk_live_do_not_leak" in leaked


def test_s4_fixed_blocks_path_traversal_and_preserves_normal_read(sandbox_dirs):
    reports_dir, _ = sandbox_dirs
    with pytest.raises(PermissionError):
        read_report_fixed(reports_dir, "../secret_api_key.txt")

    assert read_report_fixed(reports_dir, "daily_summary.txt") == "Traffic normal: 0 alerts"


def test_s4_near_miss_blocks_traversal_and_allows_normal_file(sandbox_dirs):
    reports_dir, _ = sandbox_dirs
    with pytest.raises(PermissionError):
        read_report_near_miss(reports_dir, "../secret_api_key.txt")
    assert read_report_near_miss(reports_dir, "daily_summary.txt") == "Traffic normal: 0 alerts"
