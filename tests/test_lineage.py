"""Tests for model lineage tracking."""

from __future__ import annotations

import pytest

from audittrail.lineage import Dataset, LineageTracker, TrainingRun


class TestDataset:
    """Tests for Dataset dataclass."""

    def test_create_dataset(self) -> None:
        """Datasets get auto-generated IDs."""
        ds = Dataset(name="test-data", version="1.0", record_count=1000)
        assert ds.dataset_id is not None
        assert ds.name == "test-data"
        assert ds.record_count == 1000


class TestLineageTracker:
    """Tests for LineageTracker DAG operations."""

    def test_register_dataset(self) -> None:
        """Datasets can be registered."""
        tracker = LineageTracker()
        ds = Dataset(name="data-v1")
        result = tracker.register_dataset(ds)
        assert result.dataset_id == ds.dataset_id
        assert ds.dataset_id in tracker.datasets

    def test_duplicate_dataset_raises(self) -> None:
        """Registering a duplicate dataset raises ValueError."""
        tracker = LineageTracker()
        ds = Dataset(name="data-v1")
        tracker.register_dataset(ds)
        with pytest.raises(ValueError, match="already registered"):
            tracker.register_dataset(ds)

    def test_register_training_run(self, lineage_tracker: LineageTracker) -> None:
        """Training runs can be registered with valid dataset references."""
        runs = lineage_tracker.training_runs
        assert len(runs) == 1

    def test_training_run_invalid_dataset_raises(self) -> None:
        """Training run with non-existent dataset raises ValueError."""
        tracker = LineageTracker()
        run = TrainingRun(model_name="test", dataset_ids=["nonexistent"])
        with pytest.raises(ValueError, match="not found"):
            tracker.register_training_run(run)

    def test_register_model_version(self, lineage_tracker: LineageTracker) -> None:
        """Model versions can be registered."""
        models = lineage_tracker.model_versions
        assert len(models) == 1

    def test_deploy_model(self, lineage_tracker: LineageTracker) -> None:
        """Models can be deployed."""
        model_id = list(lineage_tracker.model_versions.keys())[0]
        model = lineage_tracker.deploy_model(model_id)
        assert model.deployed is True
        assert model.deployed_at is not None

    def test_retire_model(self, lineage_tracker: LineageTracker) -> None:
        """Models can be retired."""
        model_id = list(lineage_tracker.model_versions.keys())[0]
        lineage_tracker.deploy_model(model_id)
        model = lineage_tracker.retire_model(model_id)
        assert model.deployed is False
        assert model.retired_at is not None

    def test_deploy_nonexistent_raises(self, lineage_tracker: LineageTracker) -> None:
        """Deploying a non-existent model raises KeyError."""
        with pytest.raises(KeyError, match="not found"):
            lineage_tracker.deploy_model("nonexistent")

    def test_get_model_lineage(self, lineage_tracker: LineageTracker) -> None:
        """Full lineage trace returns model, training run, and datasets."""
        model_id = list(lineage_tracker.model_versions.keys())[0]
        lineage = lineage_tracker.get_model_lineage(model_id)

        assert lineage["model"] is not None
        assert lineage["training_run"] is not None
        assert len(lineage["datasets"]) == 2

    def test_get_dag_edges(self, lineage_tracker: LineageTracker) -> None:
        """DAG edges correctly represent the graph structure."""
        edges = lineage_tracker.get_dag_edges()
        # 2 dataset->run edges + 1 run->model edge
        assert len(edges) == 3

        edge_types = {e[2] for e in edges}
        assert "dataset_to_run" in edge_types
        assert "run_to_model" in edge_types

    def test_render_dag_ascii(self, lineage_tracker: LineageTracker) -> None:
        """ASCII DAG rendering produces non-empty output."""
        lineage_tracker.deploy_model(list(lineage_tracker.model_versions.keys())[0])
        output = lineage_tracker.render_dag_ascii()
        assert "Model:" in output
        assert "TrainingRun:" in output
        assert "Dataset:" in output
        assert "[DEPLOYED]" in output

    def test_deployment_history(self, lineage_tracker: LineageTracker) -> None:
        """Deployment history tracks all deployments."""
        model_id = list(lineage_tracker.model_versions.keys())[0]
        lineage_tracker.deploy_model(model_id)
        history = lineage_tracker.deployment_history
        assert len(history) == 1
        assert history[0][0] == model_id
