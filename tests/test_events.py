"""Tests for audit event creation and serialization."""

from __future__ import annotations

from datetime import UTC, datetime

from audittrail.events import AuditEvent, EventType


class TestEventType:
    """Tests for EventType enum."""

    def test_all_event_types_exist(self) -> None:
        """All expected event types are defined."""
        expected = {
            "prompt",
            "response",
            "model_deploy",
            "model_retire",
            "training_start",
            "training_complete",
            "safety_incident",
            "access_granted",
            "access_revoked",
            "data_deletion",
            "policy_change",
            "system_error",
        }
        actual = {e.value for e in EventType}
        assert actual == expected

    def test_event_type_from_string(self) -> None:
        """EventType can be constructed from string value."""
        assert EventType("prompt") == EventType.PROMPT
        assert EventType("safety_incident") == EventType.SAFETY_INCIDENT


class TestAuditEvent:
    """Tests for AuditEvent dataclass."""

    def test_create_event_with_defaults(self) -> None:
        """Events get auto-generated ID and timestamp."""
        event = AuditEvent(event_type=EventType.PROMPT)
        assert event.event_id is not None
        assert len(event.event_id) == 36  # UUID format
        assert event.timestamp is not None
        assert event.event_type == EventType.PROMPT

    def test_create_event_with_all_fields(self) -> None:
        """Events accept all optional fields."""
        event = AuditEvent(
            event_type=EventType.RESPONSE,
            model_id="gpt-4",
            model_version="4.0",
            user_id="user-001",
            prompt="Hello",
            response="Hi there",
            latency_ms=100.5,
            input_tokens=5,
            output_tokens=10,
            metadata={"key": "value"},
        )
        assert event.model_id == "gpt-4"
        assert event.latency_ms == 100.5
        assert event.metadata == {"key": "value"}

    def test_compute_hash_deterministic(self) -> None:
        """Hash computation is deterministic for same inputs."""
        ts = datetime(2026, 1, 1, tzinfo=UTC)
        event = AuditEvent(
            event_type=EventType.PROMPT,
            event_id="test-id",
            timestamp=ts,
            prompt="test prompt",
        )
        hash1 = event.compute_hash("prev-hash")
        hash2 = event.compute_hash("prev-hash")
        assert hash1 == hash2
        assert len(hash1) == 64  # SHA-256 hex

    def test_hash_changes_with_different_previous(self) -> None:
        """Different previous hashes produce different event hashes."""
        ts = datetime(2026, 1, 1, tzinfo=UTC)
        event = AuditEvent(
            event_type=EventType.PROMPT,
            event_id="test-id",
            timestamp=ts,
        )
        hash1 = event.compute_hash("hash-a")
        hash2 = event.compute_hash("hash-b")
        assert hash1 != hash2

    def test_to_dict_serialization(self) -> None:
        """to_dict produces a JSON-serializable dictionary."""
        event = AuditEvent(
            event_type=EventType.PROMPT,
            model_id="test-model",
            user_id="user-001",
        )
        event.compute_hash("")
        data = event.to_dict()

        assert data["event_type"] == "prompt"
        assert data["model_id"] == "test-model"
        assert isinstance(data["timestamp"], str)
        assert data["event_hash"] != ""

    def test_from_dict_roundtrip(self) -> None:
        """Events survive serialization roundtrip."""
        original = AuditEvent(
            event_type=EventType.SAFETY_INCIDENT,
            model_id="claude-3",
            user_id="user-002",
            metadata={"severity": "high"},
        )
        original.compute_hash("test-prev")

        data = original.to_dict()
        restored = AuditEvent.from_dict(data)

        assert restored.event_type == original.event_type
        assert restored.event_id == original.event_id
        assert restored.model_id == original.model_id
        assert restored.metadata == original.metadata
        assert restored.event_hash == original.event_hash
