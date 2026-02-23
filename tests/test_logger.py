"""Tests for the append-only audit logger with hash chain."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from audittrail.events import EventType
from audittrail.logger import AuditLogger

if TYPE_CHECKING:
    from pathlib import Path


class TestAuditLogger:
    """Tests for AuditLogger functionality."""

    def test_log_creates_file(self, tmp_log_path: Path) -> None:
        """Logging an event creates the log file."""
        logger = AuditLogger(tmp_log_path)
        logger.log(EventType.PROMPT, prompt="test")
        assert tmp_log_path.exists()

    def test_log_returns_event(self, audit_logger: AuditLogger) -> None:
        """Logging returns the AuditEvent with computed hash."""
        event = audit_logger.log(EventType.PROMPT, prompt="test")
        assert event.event_hash != ""
        assert event.event_type == EventType.PROMPT

    def test_log_increments_count(self, audit_logger: AuditLogger) -> None:
        """Event count increments with each log."""
        assert audit_logger.event_count == 0
        audit_logger.log(EventType.PROMPT)
        assert audit_logger.event_count == 1
        audit_logger.log(EventType.RESPONSE)
        assert audit_logger.event_count == 2

    def test_hash_chain_integrity(self, audit_logger: AuditLogger) -> None:
        """Events form a valid hash chain."""
        audit_logger.log(EventType.PROMPT, prompt="first")
        audit_logger.log(EventType.RESPONSE, response="second")
        audit_logger.log(EventType.PROMPT, prompt="third")

        is_valid, errors = audit_logger.verify_chain()
        assert is_valid
        assert errors == []

    def test_get_events_returns_all(self, audit_logger: AuditLogger) -> None:
        """get_events returns all logged events in order."""
        audit_logger.log(EventType.PROMPT, prompt="first")
        audit_logger.log(EventType.RESPONSE, response="second")

        events = audit_logger.get_events()
        assert len(events) == 2
        assert events[0].prompt == "first"
        assert events[1].response == "second"

    def test_empty_log_verifies(self, audit_logger: AuditLogger) -> None:
        """An empty log passes verification."""
        is_valid, errors = audit_logger.verify_chain()
        assert is_valid
        assert errors == []

    def test_persistence_across_instances(self, tmp_log_path: Path) -> None:
        """Events persist when a new logger instance is created."""
        logger1 = AuditLogger(tmp_log_path)
        logger1.log(EventType.PROMPT, prompt="persisted")

        logger2 = AuditLogger(tmp_log_path)
        assert logger2.event_count == 1
        events = logger2.get_events()
        assert events[0].prompt == "persisted"

    def test_chain_continues_across_instances(self, tmp_log_path: Path) -> None:
        """Hash chain continues correctly across logger instances."""
        logger1 = AuditLogger(tmp_log_path)
        logger1.log(EventType.PROMPT, prompt="first")

        logger2 = AuditLogger(tmp_log_path)
        logger2.log(EventType.RESPONSE, response="second")

        is_valid, errors = logger2.verify_chain()
        assert is_valid
        assert errors == []

    def test_tamper_detection(self, tmp_log_path: Path) -> None:
        """Tampering with the log file is detected by verify_chain."""
        logger = AuditLogger(tmp_log_path)
        logger.log(EventType.PROMPT, prompt="original")
        logger.log(EventType.RESPONSE, response="original-response")

        # Tamper with the log by modifying a line
        lines = tmp_log_path.read_text().splitlines()
        data = json.loads(lines[0])
        data["prompt"] = "tampered"
        lines[0] = json.dumps(data, sort_keys=True, default=str)
        tmp_log_path.write_text("\n".join(lines) + "\n")

        tampered_logger = AuditLogger(tmp_log_path)
        is_valid, errors = tampered_logger.verify_chain()
        assert not is_valid
        assert len(errors) > 0

    def test_log_with_all_fields(self, audit_logger: AuditLogger) -> None:
        """All event fields are properly stored."""
        event = audit_logger.log(
            EventType.RESPONSE,
            model_id="gpt-4",
            model_version="4.0",
            user_id="user-001",
            prompt="test prompt",
            response="test response",
            latency_ms=150.5,
            input_tokens=10,
            output_tokens=50,
            metadata={"key": "value"},
        )
        assert event.model_id == "gpt-4"
        assert event.latency_ms == 150.5
        assert event.metadata == {"key": "value"}

    def test_creates_parent_directories(self, tmp_path: Path) -> None:
        """Logger creates parent directories if they do not exist."""
        deep_path = tmp_path / "a" / "b" / "c" / "audit.jsonl"
        logger = AuditLogger(deep_path)
        logger.log(EventType.PROMPT)
        assert deep_path.exists()
