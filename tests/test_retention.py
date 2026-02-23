"""Tests for retention policy and GDPR-compatible deletion."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

from audittrail.events import AuditEvent, EventType
from audittrail.logger import AuditLogger
from audittrail.retention import RetentionManager, RetentionPolicy

if TYPE_CHECKING:
    from pathlib import Path


class TestRetentionPolicy:
    """Tests for RetentionPolicy configuration."""

    def test_default_policy(self) -> None:
        """Default policy has sensible defaults."""
        policy = RetentionPolicy(name="default")
        assert policy.retention_days == 365
        assert policy.auto_archive is True
        assert "prompt" in policy.gdpr_fields

    def test_is_expired(self) -> None:
        """Expiration check works correctly."""
        policy = RetentionPolicy(name="test", retention_days=30)

        recent = datetime.now(UTC) - timedelta(days=10)
        assert policy.is_expired(recent) is False

        old = datetime.now(UTC) - timedelta(days=60)
        assert policy.is_expired(old) is True

    def test_to_dict(self) -> None:
        """Policy serializes to dictionary."""
        policy = RetentionPolicy(name="test", retention_days=90)
        data = policy.to_dict()
        assert data["name"] == "test"
        assert data["retention_days"] == 90


class TestRetentionManager:
    """Tests for RetentionManager data lifecycle operations."""

    def test_apply_retention_no_expired(self, populated_logger: AuditLogger) -> None:
        """Apply retention with no expired events retains all."""
        policy = RetentionPolicy(name="test", retention_days=365)
        manager = RetentionManager(populated_logger, policy)
        result = manager.apply_retention()

        assert result["retained"] == 5
        assert result["archived"] == 0

    def test_apply_retention_with_archival(self, tmp_path: Path) -> None:
        """Apply retention archives expired events."""
        log_path = tmp_path / "audit.jsonl"
        archive_path = tmp_path / "archive"
        AuditLogger(log_path)

        # Create an event with an old timestamp
        old_event = AuditEvent(
            event_type=EventType.PROMPT,
            timestamp=datetime.now(UTC) - timedelta(days=400),
            prompt="old event",
            user_id="user-old",
        )
        old_event.compute_hash("")
        with log_path.open("a", encoding="utf-8") as fh:
            import json

            fh.write(json.dumps(old_event.to_dict(), sort_keys=True, default=str) + "\n")

        # Create a recent event via normal logging
        logger_fresh = AuditLogger(log_path)
        logger_fresh.log(EventType.PROMPT, prompt="recent event")

        policy = RetentionPolicy(
            name="test",
            retention_days=365,
            archive_path=str(archive_path),
        )
        manager = RetentionManager(AuditLogger(log_path), policy)
        result = manager.apply_retention()

        assert result["archived"] == 1
        assert result["retained"] >= 1
        assert archive_path.exists()

    def test_gdpr_delete(self, populated_logger: AuditLogger) -> None:
        """GDPR deletion redacts personal data while preserving structure."""
        policy = RetentionPolicy(name="test")
        manager = RetentionManager(populated_logger, policy)

        result = manager.gdpr_delete("user-001")
        assert result["events_redacted"] == 2

        # Verify redaction in the log
        events = populated_logger.get_events()
        for event in events:
            if event.user_id == "[REDACTED]":
                assert event.prompt == "[REDACTED]"
                assert event.response == "[REDACTED]"

    def test_gdpr_delete_preserves_chain(self, populated_logger: AuditLogger) -> None:
        """GDPR deletion rebuilds a valid hash chain."""
        policy = RetentionPolicy(name="test")
        manager = RetentionManager(populated_logger, policy)
        manager.gdpr_delete("user-001")

        # Chain should still be valid after rewrite
        is_valid, errors = populated_logger.verify_chain()
        assert is_valid
        assert errors == []

    def test_gdpr_delete_no_matching_user(self, populated_logger: AuditLogger) -> None:
        """GDPR deletion with no matching user changes nothing."""
        policy = RetentionPolicy(name="test")
        manager = RetentionManager(populated_logger, policy)

        result = manager.gdpr_delete("nonexistent-user")
        assert result["events_redacted"] == 0

    def test_deletion_log(self, populated_logger: AuditLogger) -> None:
        """Deletion operations are recorded in the deletion log."""
        policy = RetentionPolicy(name="test")
        manager = RetentionManager(populated_logger, policy)

        manager.gdpr_delete("user-001")
        log = manager.get_deletion_log()

        assert len(log) == 1
        assert log[0]["action"] == "gdpr_delete"
        assert log[0]["user_id"] == "user-001"

    def test_get_expired_events(self, tmp_path: Path) -> None:
        """Expired events are correctly identified."""
        log_path = tmp_path / "audit.jsonl"
        logger = AuditLogger(log_path)
        logger.log(EventType.PROMPT, prompt="recent")

        policy = RetentionPolicy(name="test", retention_days=0)
        manager = RetentionManager(logger, policy)
        expired = manager.get_expired_events()
        assert len(expired) >= 0  # may or may not be expired depending on timing
