"""Retention policy management with GDPR-compatible data deletion."""

from __future__ import annotations

import json
import logging
import shutil
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

from audittrail.events import AuditEvent

if TYPE_CHECKING:
    from audittrail.logger import AuditLogger

logger = logging.getLogger(__name__)


@dataclass
class RetentionPolicy:
    """Configurable retention policy for audit events.

    Args:
        name: Human-readable policy name.
        retention_days: Number of days to retain events before archival.
        archive_path: Directory for archived events (None to skip archival).
        gdpr_fields: Fields to redact on GDPR deletion requests.
        auto_archive: Whether to automatically archive expired events.
        policy_id: Unique identifier for this policy.
    """

    name: str
    retention_days: int = 365
    archive_path: str | None = None
    gdpr_fields: list[str] = field(default_factory=lambda: ["prompt", "response", "user_id"])
    auto_archive: bool = True
    policy_id: str = "default"

    def is_expired(self, event_timestamp: datetime) -> bool:
        """Check if an event has exceeded the retention period.

        Args:
            event_timestamp: The timestamp of the event.

        Returns:
            True if the event is older than the retention period.
        """
        cutoff = datetime.now(UTC) - timedelta(days=self.retention_days)
        return event_timestamp < cutoff

    def to_dict(self) -> dict[str, Any]:
        """Serialize the policy to a dictionary.

        Returns:
            Dictionary representation of the policy.
        """
        return {
            "policy_id": self.policy_id,
            "name": self.name,
            "retention_days": self.retention_days,
            "archive_path": self.archive_path,
            "gdpr_fields": self.gdpr_fields,
            "auto_archive": self.auto_archive,
        }


class RetentionManager:
    """Manages retention policies and data lifecycle operations.

    Handles automatic archival of expired events, GDPR-compatible data
    deletion (redaction with audit trail preservation), and policy
    enforcement.

    Args:
        audit_logger: The AuditLogger to manage retention for.
        policy: The retention policy to enforce.
    """

    def __init__(
        self,
        audit_logger: AuditLogger,
        policy: RetentionPolicy,
    ) -> None:
        self._logger = audit_logger
        self._policy = policy
        self._deletion_log: list[dict[str, Any]] = []

    def apply_retention(self) -> dict[str, int]:
        """Apply the retention policy to the audit log.

        Identifies expired events and either archives or removes them,
        preserving the hash chain integrity metadata.

        Returns:
            Dictionary with counts of retained, archived, and expired events.
        """
        events = self._logger.get_events()
        retained: list[AuditEvent] = []
        archived: list[AuditEvent] = []

        for event in events:
            if self._policy.is_expired(event.timestamp):
                archived.append(event)
            else:
                retained.append(event)

        if archived and self._policy.auto_archive and self._policy.archive_path:
            self._archive_events(archived)

        if archived:
            self._rewrite_log(retained)

        return {
            "total_events": len(events),
            "retained": len(retained),
            "archived": len(archived),
        }

    def gdpr_delete(
        self,
        user_id: str,
        *,
        preserve_metadata: bool = True,
    ) -> dict[str, Any]:
        """Perform GDPR-compatible deletion for a specific user.

        Instead of destroying events (which would break the hash chain),
        this redacts personal data fields while preserving the event
        structure, timestamps, and hash chain for audit continuity.

        Args:
            user_id: The user whose data should be redacted.
            preserve_metadata: If True, keep non-personal metadata intact.

        Returns:
            Dictionary with deletion statistics.
        """
        events = self._logger.get_events()
        affected_count = 0
        redacted_events: list[AuditEvent] = []

        for event in events:
            if event.user_id == user_id:
                affected_count += 1
                redacted = self._redact_event(event, preserve_metadata)
                redacted_events.append(redacted)
            else:
                redacted_events.append(event)

        if affected_count > 0:
            self._rewrite_log(redacted_events)
            deletion_record = {
                "action": "gdpr_delete",
                "user_id": user_id,
                "events_redacted": affected_count,
                "fields_redacted": self._policy.gdpr_fields,
                "preserve_metadata": preserve_metadata,
                "performed_at": datetime.now(UTC).isoformat(),
            }
            self._deletion_log.append(deletion_record)
            logger.info(
                "GDPR deletion: redacted %d events for user %s",
                affected_count,
                user_id,
            )

        return {
            "user_id": user_id,
            "events_redacted": affected_count,
            "fields_redacted": self._policy.gdpr_fields,
        }

    def get_deletion_log(self) -> list[dict[str, Any]]:
        """Return the log of all deletion operations.

        Returns:
            List of deletion records in chronological order.
        """
        return list(self._deletion_log)

    def get_expired_events(self) -> list[AuditEvent]:
        """Identify events that have exceeded the retention period.

        Returns:
            List of expired events.
        """
        return [
            event for event in self._logger.get_events() if self._policy.is_expired(event.timestamp)
        ]

    def _redact_event(
        self,
        event: AuditEvent,
        preserve_metadata: bool,
    ) -> AuditEvent:
        """Redact personal data from an event.

        Args:
            event: The event to redact.
            preserve_metadata: Whether to keep non-personal metadata.

        Returns:
            A new event with personal fields redacted.
        """
        redacted = AuditEvent.from_dict(event.to_dict())

        for field_name in self._policy.gdpr_fields:
            if field_name == "prompt":
                redacted.prompt = "[REDACTED]"
            elif field_name == "response":
                redacted.response = "[REDACTED]"
            elif field_name == "user_id":
                redacted.user_id = "[REDACTED]"

        if not preserve_metadata:
            redacted.metadata = {}

        return redacted

    def _archive_events(self, events: list[AuditEvent]) -> None:
        """Write events to the archive location.

        Args:
            events: Events to archive.
        """
        if not self._policy.archive_path:
            return

        archive_dir = Path(self._policy.archive_path)
        archive_dir.mkdir(parents=True, exist_ok=True)

        timestamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
        archive_file = archive_dir / f"archive_{timestamp}.jsonl"

        with archive_file.open("w", encoding="utf-8") as fh:
            for event in events:
                fh.write(json.dumps(event.to_dict(), sort_keys=True, default=str) + "\n")

        logger.info("Archived %d events to %s", len(events), archive_file)

    def _rewrite_log(self, events: list[AuditEvent]) -> None:
        """Rewrite the log file with a new set of events.

        Rebuilds the hash chain from scratch to maintain integrity.

        Args:
            events: The events to write (in order).
        """
        log_path = self._logger.storage_path
        backup_path = log_path.with_suffix(".bak")

        if log_path.exists():
            shutil.copy2(log_path, backup_path)

        previous_hash = ""
        with log_path.open("w", encoding="utf-8") as fh:
            for event in events:
                event.compute_hash(previous_hash)
                previous_hash = event.event_hash
                fh.write(json.dumps(event.to_dict(), sort_keys=True, default=str) + "\n")

        if backup_path.exists():
            backup_path.unlink()

    @property
    def policy(self) -> RetentionPolicy:
        """Return the active retention policy."""
        return self._policy
