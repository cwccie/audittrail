"""Tests for the Click CLI interface."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from click.testing import CliRunner

from audittrail.cli import cli

if TYPE_CHECKING:
    from pathlib import Path


class TestCLI:
    """Tests for CLI commands."""

    def test_log_command(self, tmp_path: Path) -> None:
        """Log command creates an event and outputs JSON."""
        log_path = tmp_path / "audit.jsonl"
        runner = CliRunner()
        result = runner.invoke(
            cli,
            [
                "--log-path",
                str(log_path),
                "log",
                "-t",
                "prompt",
                "-m",
                "gpt-4",
                "-u",
                "user-001",
                "-p",
                "test prompt",
            ],
        )
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["status"] == "logged"
        assert "event_id" in data

    def test_query_command(self, tmp_path: Path) -> None:
        """Query command returns events as JSON."""
        log_path = tmp_path / "audit.jsonl"
        runner = CliRunner()

        # Log some events first
        runner.invoke(
            cli,
            [
                "--log-path",
                str(log_path),
                "log",
                "-t",
                "prompt",
                "-p",
                "first",
            ],
        )
        runner.invoke(
            cli,
            [
                "--log-path",
                str(log_path),
                "log",
                "-t",
                "response",
                "-r",
                "second",
            ],
        )

        result = runner.invoke(
            cli,
            [
                "--log-path",
                str(log_path),
                "query",
            ],
        )
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["total"] == 2

    def test_query_count_only(self, tmp_path: Path) -> None:
        """Query with --count-only returns just the count."""
        log_path = tmp_path / "audit.jsonl"
        runner = CliRunner()

        runner.invoke(
            cli,
            [
                "--log-path",
                str(log_path),
                "log",
                "-t",
                "prompt",
            ],
        )

        result = runner.invoke(
            cli,
            [
                "--log-path",
                str(log_path),
                "query",
                "--count-only",
            ],
        )
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["count"] == 1

    def test_verify_command_valid(self, tmp_path: Path) -> None:
        """Verify command exits 0 for valid chain."""
        log_path = tmp_path / "audit.jsonl"
        runner = CliRunner()

        runner.invoke(
            cli,
            [
                "--log-path",
                str(log_path),
                "log",
                "-t",
                "prompt",
                "-p",
                "test",
            ],
        )

        result = runner.invoke(
            cli,
            [
                "--log-path",
                str(log_path),
                "verify",
            ],
        )
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["chain_valid"] is True

    def test_report_full(self, tmp_path: Path) -> None:
        """Report command generates a full report."""
        log_path = tmp_path / "audit.jsonl"
        runner = CliRunner()

        runner.invoke(
            cli,
            [
                "--log-path",
                str(log_path),
                "log",
                "-t",
                "prompt",
                "-m",
                "gpt-4",
            ],
        )

        result = runner.invoke(
            cli,
            [
                "--log-path",
                str(log_path),
                "report",
                "--type",
                "full",
            ],
        )
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["report_type"] == "full_compliance"

    def test_report_usage(self, tmp_path: Path) -> None:
        """Report command generates a usage report."""
        log_path = tmp_path / "audit.jsonl"
        runner = CliRunner()

        runner.invoke(
            cli,
            [
                "--log-path",
                str(log_path),
                "log",
                "-t",
                "prompt",
                "--input-tokens",
                "100",
            ],
        )

        result = runner.invoke(
            cli,
            [
                "--log-path",
                str(log_path),
                "report",
                "--type",
                "usage",
            ],
        )
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert "total_events" in data

    def test_lineage_command(self, tmp_path: Path) -> None:
        """Lineage command shows summary."""
        log_path = tmp_path / "audit.jsonl"
        runner = CliRunner()
        result = runner.invoke(
            cli,
            [
                "--log-path",
                str(log_path),
                "lineage",
            ],
        )
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert "datasets" in data

    def test_lineage_dag(self, tmp_path: Path) -> None:
        """Lineage --show-dag renders ASCII output."""
        log_path = tmp_path / "audit.jsonl"
        runner = CliRunner()
        result = runner.invoke(
            cli,
            [
                "--log-path",
                str(log_path),
                "lineage",
                "--show-dag",
            ],
        )
        assert result.exit_code == 0
        assert "Lineage DAG" in result.output

    def test_log_with_metadata(self, tmp_path: Path) -> None:
        """Log command accepts JSON metadata."""
        log_path = tmp_path / "audit.jsonl"
        runner = CliRunner()
        result = runner.invoke(
            cli,
            [
                "--log-path",
                str(log_path),
                "log",
                "-t",
                "safety_incident",
                "--metadata",
                '{"severity": "high"}',
            ],
        )
        assert result.exit_code == 0

    def test_verbose_mode(self, tmp_path: Path) -> None:
        """Verbose mode does not crash."""
        log_path = tmp_path / "audit.jsonl"
        runner = CliRunner()
        result = runner.invoke(
            cli,
            [
                "--log-path",
                str(log_path),
                "--verbose",
                "log",
                "-t",
                "prompt",
            ],
        )
        assert result.exit_code == 0

    def test_query_with_filters(self, tmp_path: Path) -> None:
        """Query with filters works correctly."""
        log_path = tmp_path / "audit.jsonl"
        runner = CliRunner()

        runner.invoke(
            cli,
            [
                "--log-path",
                str(log_path),
                "log",
                "-t",
                "prompt",
                "-m",
                "gpt-4",
                "-u",
                "user-001",
            ],
        )
        runner.invoke(
            cli,
            [
                "--log-path",
                str(log_path),
                "log",
                "-t",
                "response",
                "-m",
                "claude-3",
                "-u",
                "user-002",
            ],
        )

        result = runner.invoke(
            cli,
            [
                "--log-path",
                str(log_path),
                "query",
                "-t",
                "prompt",
                "-m",
                "gpt-4",
            ],
        )
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["total"] == 1
