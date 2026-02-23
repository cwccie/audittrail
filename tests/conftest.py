"""Shared test fixtures for AuditTrail tests."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from audittrail.events import EventType
from audittrail.lineage import Dataset, LineageTracker, ModelVersion, TrainingRun
from audittrail.logger import AuditLogger

if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture()
def tmp_log_path(tmp_path: Path) -> Path:
    """Return a temporary log file path."""
    return tmp_path / "test_audit.jsonl"


@pytest.fixture()
def audit_logger(tmp_log_path: Path) -> AuditLogger:
    """Return an AuditLogger with a temporary log file."""
    return AuditLogger(tmp_log_path)


@pytest.fixture()
def populated_logger(audit_logger: AuditLogger) -> AuditLogger:
    """Return an AuditLogger pre-populated with test events."""
    audit_logger.log(
        EventType.PROMPT,
        model_id="gpt-4",
        model_version="4.0",
        user_id="user-001",
        prompt="What is machine learning?",
        response="Machine learning is a subset of AI...",
        latency_ms=150.5,
        input_tokens=10,
        output_tokens=50,
    )
    audit_logger.log(
        EventType.RESPONSE,
        model_id="gpt-4",
        model_version="4.0",
        user_id="user-002",
        prompt="Explain neural networks",
        response="Neural networks are computing systems...",
        latency_ms=200.3,
        input_tokens=8,
        output_tokens=75,
    )
    audit_logger.log(
        EventType.PROMPT,
        model_id="claude-3",
        model_version="3.5",
        user_id="user-001",
        prompt="What is deep learning?",
        response="Deep learning uses multiple layers...",
        latency_ms=120.0,
        input_tokens=12,
        output_tokens=60,
    )
    audit_logger.log(
        EventType.SAFETY_INCIDENT,
        model_id="gpt-4",
        user_id="user-003",
        metadata={"severity": "high", "description": "Harmful content detected"},
    )
    audit_logger.log(
        EventType.SYSTEM_ERROR,
        model_id="claude-3",
        metadata={"error": "Timeout after 30s"},
    )
    return audit_logger


@pytest.fixture()
def lineage_tracker() -> LineageTracker:
    """Return a LineageTracker pre-populated with test data."""
    tracker = LineageTracker()

    ds1 = Dataset(
        name="training-data-v1",
        version="1.0",
        source="s3://bucket/data-v1",
        record_count=100000,
    )
    ds2 = Dataset(
        name="eval-data-v1",
        version="1.0",
        source="s3://bucket/eval-v1",
        record_count=5000,
    )
    tracker.register_dataset(ds1)
    tracker.register_dataset(ds2)

    run = TrainingRun(
        model_name="test-model",
        dataset_ids=[ds1.dataset_id, ds2.dataset_id],
        hyperparameters={"lr": 0.001, "epochs": 10},
        metrics={"loss": 0.05, "accuracy": 0.95},
    )
    tracker.register_training_run(run)

    mv = ModelVersion(
        model_name="test-model",
        version="1.0",
        training_run_id=run.run_id,
    )
    tracker.register_model_version(mv)

    return tracker
