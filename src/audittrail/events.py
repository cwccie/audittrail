"""Audit event definitions and types."""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any


class EventType(Enum):
    """Classification of audit events."""

    PROMPT = "prompt"
    RESPONSE = "response"
    MODEL_DEPLOY = "model_deploy"
    MODEL_RETIRE = "model_retire"
    TRAINING_START = "training_start"
    TRAINING_COMPLETE = "training_complete"
    SAFETY_INCIDENT = "safety_incident"
    ACCESS_GRANTED = "access_granted"
    ACCESS_REVOKED = "access_revoked"
    DATA_DELETION = "data_deletion"
    POLICY_CHANGE = "policy_change"
    SYSTEM_ERROR = "system_error"


@dataclass
class AuditEvent:
    """An immutable audit event in the governance log.

    Each event is hash-chained to its predecessor, forming a tamper-evident
    append-only log. The hash incorporates the previous event's hash, the
    event ID, timestamp, type, and full payload.
    """

    event_type: EventType
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    model_id: str | None = None
    model_version: str | None = None
    user_id: str | None = None
    prompt: str | None = None
    response: str | None = None
    latency_ms: float | None = None
    input_tokens: int | None = None
    output_tokens: int | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    previous_hash: str = ""
    event_hash: str = ""

    def compute_hash(self, previous_hash: str = "") -> str:
        """Compute the SHA-256 hash for this event, chained to the previous hash.

        Args:
            previous_hash: Hash of the preceding event in the chain.

        Returns:
            Hex-encoded SHA-256 hash string.
        """
        self.previous_hash = previous_hash
        payload = {
            "event_id": self.event_id,
            "event_type": self.event_type.value,
            "timestamp": self.timestamp.isoformat(),
            "model_id": self.model_id,
            "model_version": self.model_version,
            "user_id": self.user_id,
            "prompt": self.prompt,
            "response": self.response,
            "latency_ms": self.latency_ms,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "metadata": self.metadata,
            "previous_hash": previous_hash,
        }
        canonical = json.dumps(payload, sort_keys=True, default=str)
        self.event_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        return self.event_hash

    def to_dict(self) -> dict[str, Any]:
        """Serialize the event to a dictionary.

        Returns:
            Dictionary representation with enum values converted to strings.
        """
        data = asdict(self)
        data["event_type"] = self.event_type.value
        data["timestamp"] = self.timestamp.isoformat()
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AuditEvent:
        """Deserialize an event from a dictionary.

        Args:
            data: Dictionary with event fields.

        Returns:
            Reconstructed AuditEvent instance.
        """
        data = dict(data)
        data["event_type"] = EventType(data["event_type"])
        if isinstance(data["timestamp"], str):
            data["timestamp"] = datetime.fromisoformat(data["timestamp"])
        return cls(**data)
