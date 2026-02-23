"""Tests for the query engine."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

from audittrail.events import EventType
from audittrail.query import QueryEngine

if TYPE_CHECKING:
    from audittrail.logger import AuditLogger


class TestQueryEngine:
    """Tests for QueryEngine filtering and search."""

    def test_query_all_events(self, populated_logger: AuditLogger) -> None:
        """Query with no filters returns all events."""
        engine = QueryEngine(populated_logger)
        results = engine.query()
        assert len(results) == 5

    def test_query_by_event_type(self, populated_logger: AuditLogger) -> None:
        """Query filters by event type."""
        engine = QueryEngine(populated_logger)
        results = engine.query(event_types=[EventType.PROMPT])
        assert len(results) == 2
        assert all(e.event_type == EventType.PROMPT for e in results)

    def test_query_by_model_id(self, populated_logger: AuditLogger) -> None:
        """Query filters by model ID."""
        engine = QueryEngine(populated_logger)
        results = engine.query(model_id="gpt-4")
        assert len(results) == 3

    def test_query_by_user_id(self, populated_logger: AuditLogger) -> None:
        """Query filters by user ID."""
        engine = QueryEngine(populated_logger)
        results = engine.query(user_id="user-001")
        assert len(results) == 2

    def test_query_text_search_prompt(self, populated_logger: AuditLogger) -> None:
        """Full-text search matches prompts."""
        engine = QueryEngine(populated_logger)
        results = engine.query(text_search="neural networks")
        assert len(results) == 1
        assert "neural" in results[0].prompt.lower()

    def test_query_text_search_response(self, populated_logger: AuditLogger) -> None:
        """Full-text search matches responses."""
        engine = QueryEngine(populated_logger)
        results = engine.query(text_search="multiple layers")
        assert len(results) == 1

    def test_query_text_search_case_insensitive(self, populated_logger: AuditLogger) -> None:
        """Full-text search is case insensitive."""
        engine = QueryEngine(populated_logger)
        results = engine.query(text_search="MACHINE LEARNING")
        assert len(results) == 1

    def test_query_with_limit(self, populated_logger: AuditLogger) -> None:
        """Query respects limit parameter."""
        engine = QueryEngine(populated_logger)
        results = engine.query(limit=2)
        assert len(results) == 2

    def test_query_with_offset(self, populated_logger: AuditLogger) -> None:
        """Query respects offset parameter."""
        engine = QueryEngine(populated_logger)
        all_events = engine.query()
        offset_events = engine.query(offset=2)
        assert len(offset_events) == len(all_events) - 2

    def test_query_combined_filters(self, populated_logger: AuditLogger) -> None:
        """Multiple filters combine with AND logic."""
        engine = QueryEngine(populated_logger)
        results = engine.query(
            event_types=[EventType.PROMPT],
            model_id="gpt-4",
            user_id="user-001",
        )
        assert len(results) == 1

    def test_count(self, populated_logger: AuditLogger) -> None:
        """Count returns number of matching events."""
        engine = QueryEngine(populated_logger)
        assert engine.count() == 5
        assert engine.count(event_types=[EventType.SAFETY_INCIDENT]) == 1

    def test_aggregate_by_model(self, populated_logger: AuditLogger) -> None:
        """Aggregation by model computes correct statistics."""
        engine = QueryEngine(populated_logger)
        stats = engine.aggregate_by_model()

        assert "gpt-4" in stats
        assert stats["gpt-4"]["event_count"] == 3
        assert stats["gpt-4"]["total_input_tokens"] == 18

    def test_aggregate_by_user(self, populated_logger: AuditLogger) -> None:
        """Aggregation by user counts events per user."""
        engine = QueryEngine(populated_logger)
        stats = engine.aggregate_by_user()

        assert stats["user-001"] == 2
        assert stats["user-002"] == 1

    def test_query_time_range(self, populated_logger: AuditLogger) -> None:
        """Query filters by time range."""
        engine = QueryEngine(populated_logger)
        future = datetime.now(UTC) + timedelta(hours=1)
        past = datetime.now(UTC) - timedelta(hours=1)

        results = engine.query(start_time=future)
        assert len(results) == 0

        results = engine.query(start_time=past)
        assert len(results) == 5
