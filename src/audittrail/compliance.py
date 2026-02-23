"""Compliance reporting for AI governance audits."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from audittrail.events import EventType
from audittrail.query import QueryEngine

if TYPE_CHECKING:
    from audittrail.lineage import LineageTracker
    from audittrail.logger import AuditLogger


class ComplianceReporter:
    """Generate compliance reports for regulators and internal audits.

    Produces structured reports covering model inventory, usage statistics,
    safety incidents, data lineage, and chain integrity verification.

    Args:
        audit_logger: The AuditLogger to report on.
        lineage_tracker: Optional LineageTracker for model lineage data.
    """

    def __init__(
        self,
        audit_logger: AuditLogger,
        lineage_tracker: LineageTracker | None = None,
    ) -> None:
        self._logger = audit_logger
        self._query = QueryEngine(audit_logger)
        self._lineage = lineage_tracker

    def generate_model_inventory(self) -> list[dict[str, Any]]:
        """Generate a model inventory report.

        Returns:
            List of model records with usage statistics.
        """
        stats = self._query.aggregate_by_model()
        inventory: list[dict[str, Any]] = []

        for model_id, model_stats in stats.items():
            record: dict[str, Any] = {
                "model_id": model_id,
                "event_count": model_stats["event_count"],
                "total_input_tokens": model_stats["total_input_tokens"],
                "total_output_tokens": model_stats["total_output_tokens"],
                "avg_latency_ms": round(model_stats["avg_latency_ms"], 2),
            }

            if self._lineage:
                for mv in self._lineage.model_versions.values():
                    if mv.model_name == model_id or mv.model_id == model_id:
                        record["version"] = mv.version
                        record["deployed"] = mv.deployed
                        record["deployed_at"] = (
                            mv.deployed_at.isoformat() if mv.deployed_at else None
                        )
                        record["retired_at"] = mv.retired_at.isoformat() if mv.retired_at else None
                        break

            inventory.append(record)

        return inventory

    def generate_usage_report(
        self,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
    ) -> dict[str, Any]:
        """Generate a usage statistics report.

        Args:
            start_time: Start of reporting period.
            end_time: End of reporting period.

        Returns:
            Dictionary with usage statistics.
        """
        events = self._query.query(start_time=start_time, end_time=end_time)

        total_input_tokens = 0
        total_output_tokens = 0
        latencies: list[float] = []
        event_type_counts: dict[str, int] = {}

        for event in events:
            if event.input_tokens:
                total_input_tokens += event.input_tokens
            if event.output_tokens:
                total_output_tokens += event.output_tokens
            if event.latency_ms is not None:
                latencies.append(event.latency_ms)

            et = event.event_type.value
            event_type_counts[et] = event_type_counts.get(et, 0) + 1

        return {
            "period_start": start_time.isoformat() if start_time else None,
            "period_end": end_time.isoformat() if end_time else None,
            "total_events": len(events),
            "event_type_breakdown": event_type_counts,
            "total_input_tokens": total_input_tokens,
            "total_output_tokens": total_output_tokens,
            "avg_latency_ms": (round(sum(latencies) / len(latencies), 2) if latencies else 0.0),
            "unique_users": len({e.user_id for e in events if e.user_id}),
            "unique_models": len({e.model_id for e in events if e.model_id}),
        }

    def generate_safety_report(
        self,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
    ) -> dict[str, Any]:
        """Generate a safety incidents report.

        Args:
            start_time: Start of reporting period.
            end_time: End of reporting period.

        Returns:
            Dictionary with safety incident details.
        """
        incidents = self._query.query(
            start_time=start_time,
            end_time=end_time,
            event_types=[EventType.SAFETY_INCIDENT],
        )

        errors = self._query.query(
            start_time=start_time,
            end_time=end_time,
            event_types=[EventType.SYSTEM_ERROR],
        )

        return {
            "period_start": start_time.isoformat() if start_time else None,
            "period_end": end_time.isoformat() if end_time else None,
            "total_safety_incidents": len(incidents),
            "total_system_errors": len(errors),
            "incidents": [
                {
                    "event_id": e.event_id,
                    "timestamp": e.timestamp.isoformat(),
                    "model_id": e.model_id,
                    "user_id": e.user_id,
                    "metadata": e.metadata,
                }
                for e in incidents
            ],
            "errors": [
                {
                    "event_id": e.event_id,
                    "timestamp": e.timestamp.isoformat(),
                    "model_id": e.model_id,
                    "metadata": e.metadata,
                }
                for e in errors
            ],
        }

    def generate_lineage_report(self) -> dict[str, Any]:
        """Generate a data lineage report.

        Returns:
            Dictionary with lineage graph summary.
        """
        if not self._lineage:
            return {
                "datasets": 0,
                "training_runs": 0,
                "model_versions": 0,
                "deployments": 0,
                "lineage_available": False,
            }

        deployed_count = sum(1 for mv in self._lineage.model_versions.values() if mv.deployed)

        return {
            "lineage_available": True,
            "datasets": len(self._lineage.datasets),
            "training_runs": len(self._lineage.training_runs),
            "model_versions": len(self._lineage.model_versions),
            "deployed_models": deployed_count,
            "deployment_history_count": len(self._lineage.deployment_history),
            "dag_edges": len(self._lineage.get_dag_edges()),
        }

    def generate_chain_integrity_report(self) -> dict[str, Any]:
        """Generate a hash chain integrity verification report.

        Returns:
            Dictionary with chain verification results.
        """
        is_valid, errors = self._logger.verify_chain()

        return {
            "chain_valid": is_valid,
            "total_events": self._logger.event_count,
            "last_hash": self._logger.last_hash[:32] + "..." if self._logger.last_hash else "",
            "errors": errors,
            "verified_at": datetime.now(UTC).isoformat(),
        }

    def generate_full_report(
        self,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
    ) -> dict[str, Any]:
        """Generate a comprehensive compliance report.

        Combines model inventory, usage stats, safety incidents, lineage,
        and chain integrity into a single report.

        Args:
            start_time: Start of reporting period.
            end_time: End of reporting period.

        Returns:
            Dictionary containing all report sections.
        """
        return {
            "report_type": "full_compliance",
            "generated_at": datetime.now(UTC).isoformat(),
            "model_inventory": self.generate_model_inventory(),
            "usage": self.generate_usage_report(start_time, end_time),
            "safety": self.generate_safety_report(start_time, end_time),
            "lineage": self.generate_lineage_report(),
            "chain_integrity": self.generate_chain_integrity_report(),
        }
