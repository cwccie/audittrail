"""Tests for compliance reporting."""

from __future__ import annotations

from typing import TYPE_CHECKING

from audittrail.compliance import ComplianceReporter

if TYPE_CHECKING:
    from audittrail.lineage import LineageTracker
    from audittrail.logger import AuditLogger


class TestComplianceReporter:
    """Tests for ComplianceReporter report generation."""

    def test_model_inventory(self, populated_logger: AuditLogger) -> None:
        """Model inventory lists all models with statistics."""
        reporter = ComplianceReporter(populated_logger)
        inventory = reporter.generate_model_inventory()

        model_ids = {item["model_id"] for item in inventory}
        assert "gpt-4" in model_ids
        assert "claude-3" in model_ids

    def test_model_inventory_with_lineage(
        self, populated_logger: AuditLogger, lineage_tracker: LineageTracker
    ) -> None:
        """Model inventory includes lineage data when available."""
        reporter = ComplianceReporter(populated_logger, lineage_tracker)
        inventory = reporter.generate_model_inventory()
        assert len(inventory) > 0

    def test_usage_report(self, populated_logger: AuditLogger) -> None:
        """Usage report contains expected statistics."""
        reporter = ComplianceReporter(populated_logger)
        report = reporter.generate_usage_report()

        assert report["total_events"] == 5
        assert report["total_input_tokens"] > 0
        assert report["unique_users"] > 0
        assert "event_type_breakdown" in report

    def test_safety_report(self, populated_logger: AuditLogger) -> None:
        """Safety report identifies incidents and errors."""
        reporter = ComplianceReporter(populated_logger)
        report = reporter.generate_safety_report()

        assert report["total_safety_incidents"] == 1
        assert report["total_system_errors"] == 1
        assert len(report["incidents"]) == 1

    def test_lineage_report_without_tracker(self, populated_logger: AuditLogger) -> None:
        """Lineage report without tracker shows unavailable."""
        reporter = ComplianceReporter(populated_logger)
        report = reporter.generate_lineage_report()
        assert report["lineage_available"] is False

    def test_lineage_report_with_tracker(
        self, populated_logger: AuditLogger, lineage_tracker: LineageTracker
    ) -> None:
        """Lineage report with tracker shows graph statistics."""
        reporter = ComplianceReporter(populated_logger, lineage_tracker)
        report = reporter.generate_lineage_report()

        assert report["lineage_available"] is True
        assert report["datasets"] == 2
        assert report["training_runs"] == 1
        assert report["model_versions"] == 1

    def test_chain_integrity_report(self, populated_logger: AuditLogger) -> None:
        """Chain integrity report verifies the hash chain."""
        reporter = ComplianceReporter(populated_logger)
        report = reporter.generate_chain_integrity_report()

        assert report["chain_valid"] is True
        assert report["total_events"] == 5
        assert "verified_at" in report

    def test_full_report(self, populated_logger: AuditLogger) -> None:
        """Full report contains all sections."""
        reporter = ComplianceReporter(populated_logger)
        report = reporter.generate_full_report()

        assert report["report_type"] == "full_compliance"
        assert "model_inventory" in report
        assert "usage" in report
        assert "safety" in report
        assert "lineage" in report
        assert "chain_integrity" in report
