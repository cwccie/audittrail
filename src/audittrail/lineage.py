"""Model lineage tracking: dataset -> training run -> model version -> deployment."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any


@dataclass
class Dataset:
    """A training dataset in the lineage graph.

    Args:
        name: Human-readable dataset name.
        version: Dataset version string.
        source: Origin of the dataset (URL, path, description).
        record_count: Number of records in the dataset.
        created_at: When the dataset was created or registered.
        dataset_id: Unique identifier (auto-generated if not provided).
        metadata: Arbitrary additional metadata.
    """

    name: str
    version: str = "1.0"
    source: str = ""
    record_count: int = 0
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    dataset_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class TrainingRun:
    """A model training run linking datasets to a model version.

    Args:
        model_name: Name of the model being trained.
        dataset_ids: List of dataset IDs used in training.
        hyperparameters: Training hyperparameters.
        started_at: When training started.
        completed_at: When training finished (None if still running).
        run_id: Unique identifier (auto-generated if not provided).
        metrics: Training metrics (loss, accuracy, etc.).
        metadata: Arbitrary additional metadata.
    """

    model_name: str
    dataset_ids: list[str] = field(default_factory=list)
    hyperparameters: dict[str, Any] = field(default_factory=dict)
    started_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    completed_at: datetime | None = None
    run_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    metrics: dict[str, float] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class ModelVersion:
    """A versioned model artifact produced by a training run.

    Args:
        model_name: Name of the model.
        version: Version string.
        training_run_id: ID of the training run that produced this version.
        deployed: Whether this version is currently deployed.
        deployed_at: When this version was deployed (None if not deployed).
        retired_at: When this version was retired (None if still active).
        model_id: Unique identifier (auto-generated if not provided).
        metadata: Arbitrary additional metadata.
    """

    model_name: str
    version: str
    training_run_id: str = ""
    deployed: bool = False
    deployed_at: datetime | None = None
    retired_at: datetime | None = None
    model_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    metadata: dict[str, Any] = field(default_factory=dict)


class LineageTracker:
    """Tracks model training lineage as a directed acyclic graph.

    The lineage graph connects datasets -> training runs -> model versions,
    enabling full provenance tracking from deployed model back to training data.
    """

    def __init__(self) -> None:
        self._datasets: dict[str, Dataset] = {}
        self._training_runs: dict[str, TrainingRun] = {}
        self._model_versions: dict[str, ModelVersion] = {}
        self._deployments: list[tuple[str, datetime]] = []

    def register_dataset(self, dataset: Dataset) -> Dataset:
        """Register a dataset in the lineage graph.

        Args:
            dataset: The dataset to register.

        Returns:
            The registered dataset.

        Raises:
            ValueError: If a dataset with the same ID already exists.
        """
        if dataset.dataset_id in self._datasets:
            msg = f"Dataset {dataset.dataset_id} already registered"
            raise ValueError(msg)
        self._datasets[dataset.dataset_id] = dataset
        return dataset

    def register_training_run(self, run: TrainingRun) -> TrainingRun:
        """Register a training run in the lineage graph.

        Args:
            run: The training run to register.

        Returns:
            The registered training run.

        Raises:
            ValueError: If a run with the same ID already exists, or if
                referenced datasets are not registered.
        """
        if run.run_id in self._training_runs:
            msg = f"Training run {run.run_id} already registered"
            raise ValueError(msg)

        for ds_id in run.dataset_ids:
            if ds_id not in self._datasets:
                msg = f"Dataset {ds_id} not found in lineage graph"
                raise ValueError(msg)

        self._training_runs[run.run_id] = run
        return run

    def register_model_version(self, model: ModelVersion) -> ModelVersion:
        """Register a model version in the lineage graph.

        Args:
            model: The model version to register.

        Returns:
            The registered model version.

        Raises:
            ValueError: If a model with the same ID already exists, or if
                the referenced training run is not registered.
        """
        if model.model_id in self._model_versions:
            msg = f"Model version {model.model_id} already registered"
            raise ValueError(msg)

        if model.training_run_id and model.training_run_id not in self._training_runs:
            msg = f"Training run {model.training_run_id} not found in lineage graph"
            raise ValueError(msg)

        self._model_versions[model.model_id] = model
        return model

    def deploy_model(self, model_id: str) -> ModelVersion:
        """Mark a model version as deployed.

        Args:
            model_id: ID of the model version to deploy.

        Returns:
            The updated model version.

        Raises:
            KeyError: If the model version is not found.
        """
        if model_id not in self._model_versions:
            msg = f"Model version {model_id} not found"
            raise KeyError(msg)

        model = self._model_versions[model_id]
        model.deployed = True
        model.deployed_at = datetime.now(UTC)
        self._deployments.append((model_id, model.deployed_at))
        return model

    def retire_model(self, model_id: str) -> ModelVersion:
        """Mark a model version as retired.

        Args:
            model_id: ID of the model version to retire.

        Returns:
            The updated model version.

        Raises:
            KeyError: If the model version is not found.
        """
        if model_id not in self._model_versions:
            msg = f"Model version {model_id} not found"
            raise KeyError(msg)

        model = self._model_versions[model_id]
        model.deployed = False
        model.retired_at = datetime.now(UTC)
        return model

    def get_model_lineage(self, model_id: str) -> dict[str, Any]:
        """Trace full lineage from a model version back to its training data.

        Args:
            model_id: ID of the model version to trace.

        Returns:
            Dictionary containing the model, its training run, and datasets.

        Raises:
            KeyError: If the model version is not found.
        """
        if model_id not in self._model_versions:
            msg = f"Model version {model_id} not found"
            raise KeyError(msg)

        model = self._model_versions[model_id]
        result: dict[str, Any] = {"model": model}

        if model.training_run_id and model.training_run_id in self._training_runs:
            run = self._training_runs[model.training_run_id]
            result["training_run"] = run
            result["datasets"] = [
                self._datasets[ds_id] for ds_id in run.dataset_ids if ds_id in self._datasets
            ]
        else:
            result["training_run"] = None
            result["datasets"] = []

        return result

    def get_dag_edges(self) -> list[tuple[str, str, str]]:
        """Get all edges in the lineage DAG for visualization.

        Returns:
            List of (source_id, target_id, edge_type) tuples where edge_type
            is one of 'dataset_to_run', 'run_to_model'.
        """
        edges: list[tuple[str, str, str]] = []

        for run in self._training_runs.values():
            for ds_id in run.dataset_ids:
                edges.append((ds_id, run.run_id, "dataset_to_run"))

        for model in self._model_versions.values():
            if model.training_run_id:
                edges.append((model.training_run_id, model.model_id, "run_to_model"))

        return edges

    def render_dag_ascii(self) -> str:
        """Render the lineage DAG as an ASCII diagram.

        Returns:
            Multi-line string representing the DAG structure.
        """
        lines: list[str] = []
        lines.append("=== Model Lineage DAG ===")
        lines.append("")

        for model in self._model_versions.values():
            status = (
                "[DEPLOYED]"
                if model.deployed
                else "[RETIRED]"
                if model.retired_at
                else "[REGISTERED]"
            )
            lines.append(f"  Model: {model.model_name} v{model.version} {status}")
            lines.append(f"    ID: {model.model_id[:12]}...")

            if model.training_run_id and model.training_run_id in self._training_runs:
                run = self._training_runs[model.training_run_id]
                lines.append("    |")
                lines.append(f"    +-- TrainingRun: {run.run_id[:12]}...")
                if run.metrics:
                    metrics_str = ", ".join(f"{k}={v:.4f}" for k, v in run.metrics.items())
                    lines.append(f"    |   Metrics: {metrics_str}")

                for ds_id in run.dataset_ids:
                    if ds_id in self._datasets:
                        ds = self._datasets[ds_id]
                        lines.append("    |   |")
                        lines.append(f"    |   +-- Dataset: {ds.name} v{ds.version}")
                        lines.append(f"    |       Records: {ds.record_count:,}")

            lines.append("")

        return "\n".join(lines) if lines else "Empty lineage graph"

    @property
    def datasets(self) -> dict[str, Dataset]:
        """Return registered datasets."""
        return dict(self._datasets)

    @property
    def training_runs(self) -> dict[str, TrainingRun]:
        """Return registered training runs."""
        return dict(self._training_runs)

    @property
    def model_versions(self) -> dict[str, ModelVersion]:
        """Return registered model versions."""
        return dict(self._model_versions)

    @property
    def deployment_history(self) -> list[tuple[str, datetime]]:
        """Return deployment history as (model_id, deployed_at) tuples."""
        return list(self._deployments)
