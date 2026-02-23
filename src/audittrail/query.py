"""Query engine for searching and filtering audit events."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from datetime import datetime

    from audittrail.events import AuditEvent, EventType
    from audittrail.logger import AuditLogger


class QueryEngine:
    """Search and filter audit events from an AuditLogger.

    Provides time-range queries, filtering by model/user/event type,
    and full-text search on prompts and responses.

    Args:
        audit_logger: The AuditLogger instance to query against.
    """

    def __init__(self, audit_logger: AuditLogger) -> None:
        self._logger = audit_logger

    def query(
        self,
        *,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        event_types: list[EventType] | None = None,
        model_id: str | None = None,
        model_version: str | None = None,
        user_id: str | None = None,
        text_search: str | None = None,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[AuditEvent]:
        """Query audit events with filters.

        All filters are combined with AND logic. Omitting a filter means
        no constraint on that dimension.

        Args:
            start_time: Only include events at or after this time.
            end_time: Only include events at or before this time.
            event_types: Only include events of these types.
            model_id: Only include events for this model.
            model_version: Only include events for this model version.
            user_id: Only include events for this user.
            text_search: Full-text search across prompt and response fields
                (case-insensitive substring match).
            limit: Maximum number of results to return.
            offset: Number of matching results to skip.

        Returns:
            List of matching AuditEvent objects.
        """
        events = self._logger.get_events()
        filtered = self._apply_filters(
            events,
            start_time=start_time,
            end_time=end_time,
            event_types=event_types,
            model_id=model_id,
            model_version=model_version,
            user_id=user_id,
            text_search=text_search,
        )

        if offset:
            filtered = filtered[offset:]
        if limit is not None:
            filtered = filtered[:limit]

        return filtered

    def count(
        self,
        *,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        event_types: list[EventType] | None = None,
        model_id: str | None = None,
        user_id: str | None = None,
    ) -> int:
        """Count events matching the given filters.

        Args:
            start_time: Only count events at or after this time.
            end_time: Only count events at or before this time.
            event_types: Only count events of these types.
            model_id: Only count events for this model.
            user_id: Only count events for this user.

        Returns:
            Number of matching events.
        """
        events = self._logger.get_events()
        filtered = self._apply_filters(
            events,
            start_time=start_time,
            end_time=end_time,
            event_types=event_types,
            model_id=model_id,
            user_id=user_id,
        )
        return len(filtered)

    def aggregate_by_model(
        self,
        *,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
    ) -> dict[str, dict[str, Any]]:
        """Aggregate event statistics grouped by model.

        Args:
            start_time: Only include events at or after this time.
            end_time: Only include events at or before this time.

        Returns:
            Dictionary mapping model_id to statistics (event_count,
            total_input_tokens, total_output_tokens, avg_latency_ms).
        """
        events = self._apply_filters(
            self._logger.get_events(),
            start_time=start_time,
            end_time=end_time,
        )

        models: dict[str, dict[str, Any]] = {}
        for event in events:
            mid = event.model_id or "unknown"
            if mid not in models:
                models[mid] = {
                    "event_count": 0,
                    "total_input_tokens": 0,
                    "total_output_tokens": 0,
                    "latency_samples": [],
                }
            stats = models[mid]
            stats["event_count"] += 1
            if event.input_tokens:
                stats["total_input_tokens"] += event.input_tokens
            if event.output_tokens:
                stats["total_output_tokens"] += event.output_tokens
            if event.latency_ms is not None:
                stats["latency_samples"].append(event.latency_ms)

        for _mid, stats in models.items():
            samples = stats.pop("latency_samples")
            stats["avg_latency_ms"] = sum(samples) / len(samples) if samples else 0.0

        return models

    def aggregate_by_user(
        self,
        *,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
    ) -> dict[str, int]:
        """Count events per user.

        Args:
            start_time: Only include events at or after this time.
            end_time: Only include events at or before this time.

        Returns:
            Dictionary mapping user_id to event count.
        """
        events = self._apply_filters(
            self._logger.get_events(),
            start_time=start_time,
            end_time=end_time,
        )

        users: dict[str, int] = {}
        for event in events:
            uid = event.user_id or "anonymous"
            users[uid] = users.get(uid, 0) + 1

        return users

    @staticmethod
    def _apply_filters(
        events: list[AuditEvent],
        *,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        event_types: list[EventType] | None = None,
        model_id: str | None = None,
        model_version: str | None = None,
        user_id: str | None = None,
        text_search: str | None = None,
    ) -> list[AuditEvent]:
        """Apply filters to a list of events.

        Args:
            events: Events to filter.
            start_time: Minimum timestamp (inclusive).
            end_time: Maximum timestamp (inclusive).
            event_types: Allowed event types.
            model_id: Required model ID.
            model_version: Required model version.
            user_id: Required user ID.
            text_search: Case-insensitive substring to search in prompt/response.

        Returns:
            Filtered list of events.
        """
        result: list[AuditEvent] = []
        search_lower = text_search.lower() if text_search else None

        for event in events:
            if start_time and event.timestamp < start_time:
                continue
            if end_time and event.timestamp > end_time:
                continue
            if event_types and event.event_type not in event_types:
                continue
            if model_id and event.model_id != model_id:
                continue
            if model_version and event.model_version != model_version:
                continue
            if user_id and event.user_id != user_id:
                continue
            if search_lower:
                prompt_match = event.prompt and search_lower in event.prompt.lower()
                response_match = event.response and search_lower in event.response.lower()
                if not (prompt_match or response_match):
                    continue
            result.append(event)

        return result
