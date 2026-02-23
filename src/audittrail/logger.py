"""Immutable append-only audit logger with hash chain integrity."""

from __future__ import annotations

import json
import logging
import threading
from pathlib import Path
from typing import Any

from audittrail.events import AuditEvent, EventType

logger = logging.getLogger(__name__)


class AuditLogger:
    """Append-only audit logger with cryptographic hash chain.

    Events are written to a JSONL file, each line containing a single
    serialized AuditEvent. Every event's hash incorporates the previous
    event's hash, creating a tamper-evident chain.

    Args:
        storage_path: Path to the JSONL log file.
        auto_flush: Whether to flush after every write.
    """

    def __init__(self, storage_path: str | Path, auto_flush: bool = True) -> None:
        self._storage_path = Path(storage_path)
        self._auto_flush = auto_flush
        self._lock = threading.Lock()
        self._last_hash = ""
        self._event_count = 0

        self._storage_path.parent.mkdir(parents=True, exist_ok=True)

        if self._storage_path.exists():
            self._rebuild_chain_state()

    def _rebuild_chain_state(self) -> None:
        """Rebuild the chain state from existing log file."""
        with self._storage_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                data = json.loads(line)
                self._last_hash = data.get("event_hash", "")
                self._event_count += 1

    def log(
        self,
        event_type: EventType,
        *,
        model_id: str | None = None,
        model_version: str | None = None,
        user_id: str | None = None,
        prompt: str | None = None,
        response: str | None = None,
        latency_ms: float | None = None,
        input_tokens: int | None = None,
        output_tokens: int | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> AuditEvent:
        """Log a new audit event to the append-only chain.

        Args:
            event_type: Classification of this event.
            model_id: Identifier of the model involved.
            model_version: Version string of the model.
            user_id: Identifier of the user or system actor.
            prompt: The input prompt text.
            response: The model response text.
            latency_ms: Response latency in milliseconds.
            input_tokens: Number of input tokens consumed.
            output_tokens: Number of output tokens generated.
            metadata: Arbitrary additional metadata.

        Returns:
            The logged AuditEvent with computed hash.
        """
        event = AuditEvent(
            event_type=event_type,
            model_id=model_id,
            model_version=model_version,
            user_id=user_id,
            prompt=prompt,
            response=response,
            latency_ms=latency_ms,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            metadata=metadata or {},
        )

        with self._lock:
            event.compute_hash(self._last_hash)
            self._write_event(event)
            self._last_hash = event.event_hash
            self._event_count += 1

        logger.debug("Logged event %s (type=%s)", event.event_id, event_type.value)
        return event

    def _write_event(self, event: AuditEvent) -> None:
        """Write a single event to the log file.

        Args:
            event: The event to write.
        """
        with self._storage_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event.to_dict(), sort_keys=True, default=str) + "\n")
            if self._auto_flush:
                fh.flush()

    def get_events(self) -> list[AuditEvent]:
        """Read all events from the log file.

        Returns:
            List of all AuditEvent objects in chain order.
        """
        events: list[AuditEvent] = []
        if not self._storage_path.exists():
            return events

        with self._storage_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                data = json.loads(line)
                events.append(AuditEvent.from_dict(data))

        return events

    def verify_chain(self) -> tuple[bool, list[str]]:
        """Verify the integrity of the entire hash chain.

        Returns:
            Tuple of (is_valid, list_of_errors). An empty error list means
            the chain is intact.
        """
        events = self.get_events()
        errors: list[str] = []
        previous_hash = ""

        for idx, event in enumerate(events):
            stored_hash = event.event_hash
            recomputed = event.compute_hash(previous_hash)

            if stored_hash != recomputed:
                errors.append(
                    f"Hash mismatch at event {idx} ({event.event_id}): "
                    f"stored={stored_hash[:16]}... recomputed={recomputed[:16]}..."
                )

            if event.previous_hash != previous_hash:
                errors.append(
                    f"Chain break at event {idx} ({event.event_id}): "
                    f"expected previous={previous_hash[:16]}... "
                    f"got={event.previous_hash[:16]}..."
                )

            previous_hash = stored_hash

        return (len(errors) == 0, errors)

    @property
    def event_count(self) -> int:
        """Return the number of events in the log."""
        return self._event_count

    @property
    def last_hash(self) -> str:
        """Return the hash of the most recent event."""
        return self._last_hash

    @property
    def storage_path(self) -> Path:
        """Return the path to the log file."""
        return self._storage_path
