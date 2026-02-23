"""Command-line interface for AuditTrail governance logger."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from typing import Any

import click

from audittrail.compliance import ComplianceReporter
from audittrail.events import EventType
from audittrail.lineage import LineageTracker
from audittrail.logger import AuditLogger
from audittrail.query import QueryEngine

DEFAULT_LOG_PATH = "audit.jsonl"


def _get_logger(ctx: click.Context) -> AuditLogger:
    """Get or create the AuditLogger from Click context.

    Args:
        ctx: Click context.

    Returns:
        AuditLogger instance.
    """
    log_path = ctx.obj.get("log_path", DEFAULT_LOG_PATH)
    return AuditLogger(log_path)


def _output_json(data: Any) -> None:
    """Write JSON data to stdout.

    Args:
        data: Data to serialize.
    """
    click.echo(json.dumps(data, indent=2, default=str))


@click.group()
@click.option(
    "--log-path",
    default=DEFAULT_LOG_PATH,
    envvar="AUDITTRAIL_LOG_PATH",
    help="Path to the audit log file.",
)
@click.option(
    "--verbose",
    is_flag=True,
    default=False,
    help="Enable verbose logging.",
)
@click.pass_context
def cli(ctx: click.Context, log_path: str, verbose: bool) -> None:
    """AuditTrail - AI system governance logger.

    Provides immutable, hash-chained audit logging for AI systems with
    model lineage tracking, compliance reporting, and GDPR-compatible
    data management.
    """
    ctx.ensure_object(dict)
    ctx.obj["log_path"] = log_path

    if verbose:
        logging.basicConfig(level=logging.DEBUG, format="%(levelname)s: %(message)s")


@cli.command()
@click.option("--event-type", "-t", required=True, type=click.Choice([e.value for e in EventType]))
@click.option("--model-id", "-m", default=None, help="Model identifier.")
@click.option("--model-version", "-v", default=None, help="Model version.")
@click.option("--user-id", "-u", default=None, help="User identifier.")
@click.option("--prompt", "-p", default=None, help="Prompt text.")
@click.option("--response", "-r", default=None, help="Response text.")
@click.option("--latency", default=None, type=float, help="Latency in milliseconds.")
@click.option("--input-tokens", default=None, type=int, help="Input token count.")
@click.option("--output-tokens", default=None, type=int, help="Output token count.")
@click.option("--metadata", default=None, help="JSON metadata string.")
@click.pass_context
def log(
    ctx: click.Context,
    event_type: str,
    model_id: str | None,
    model_version: str | None,
    user_id: str | None,
    prompt: str | None,
    response: str | None,
    latency: float | None,
    input_tokens: int | None,
    output_tokens: int | None,
    metadata: str | None,
) -> None:
    """Log a new audit event."""
    audit_logger = _get_logger(ctx)

    parsed_metadata: dict[str, Any] = {}
    if metadata:
        parsed_metadata = json.loads(metadata)

    event = audit_logger.log(
        EventType(event_type),
        model_id=model_id,
        model_version=model_version,
        user_id=user_id,
        prompt=prompt,
        response=response,
        latency_ms=latency,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        metadata=parsed_metadata,
    )

    _output_json(
        {
            "status": "logged",
            "event_id": event.event_id,
            "event_hash": event.event_hash,
        }
    )


@cli.command()
@click.option("--event-type", "-t", default=None, type=click.Choice([e.value for e in EventType]))
@click.option("--model-id", "-m", default=None, help="Filter by model ID.")
@click.option("--user-id", "-u", default=None, help="Filter by user ID.")
@click.option("--text", "-s", default=None, help="Full-text search in prompts/responses.")
@click.option("--start", default=None, help="Start time (ISO 8601).")
@click.option("--end", default=None, help="End time (ISO 8601).")
@click.option("--limit", "-n", default=None, type=int, help="Maximum results.")
@click.option("--offset", default=0, type=int, help="Skip N results.")
@click.option("--count-only", is_flag=True, default=False, help="Return count only.")
@click.pass_context
def query(
    ctx: click.Context,
    event_type: str | None,
    model_id: str | None,
    user_id: str | None,
    text: str | None,
    start: str | None,
    end: str | None,
    limit: int | None,
    offset: int,
    count_only: bool,
) -> None:
    """Query and search audit events."""
    audit_logger = _get_logger(ctx)
    engine = QueryEngine(audit_logger)

    event_types = [EventType(event_type)] if event_type else None
    start_time = datetime.fromisoformat(start) if start else None
    end_time = datetime.fromisoformat(end) if end else None

    if count_only:
        result = engine.count(
            start_time=start_time,
            end_time=end_time,
            event_types=event_types,
            model_id=model_id,
            user_id=user_id,
        )
        _output_json({"count": result})
        return

    events = engine.query(
        start_time=start_time,
        end_time=end_time,
        event_types=event_types,
        model_id=model_id,
        user_id=user_id,
        text_search=text,
        limit=limit,
        offset=offset,
    )

    _output_json(
        {
            "total": len(events),
            "events": [e.to_dict() for e in events],
        }
    )


@cli.command()
@click.pass_context
def verify(ctx: click.Context) -> None:
    """Verify hash chain integrity of the audit log."""
    audit_logger = _get_logger(ctx)
    is_valid, errors = audit_logger.verify_chain()

    result = {
        "chain_valid": is_valid,
        "total_events": audit_logger.event_count,
        "errors": errors,
        "verified_at": datetime.now(UTC).isoformat(),
    }

    _output_json(result)

    if not is_valid:
        ctx.exit(1)


@cli.command()
@click.option(
    "--type",
    "report_type",
    default="full",
    type=click.Choice(["full", "usage", "safety", "lineage", "inventory", "integrity"]),
)
@click.option("--start", default=None, help="Start time (ISO 8601).")
@click.option("--end", default=None, help="End time (ISO 8601).")
@click.pass_context
def report(
    ctx: click.Context,
    report_type: str,
    start: str | None,
    end: str | None,
) -> None:
    """Generate compliance reports."""
    audit_logger = _get_logger(ctx)
    reporter = ComplianceReporter(audit_logger)

    start_time = datetime.fromisoformat(start) if start else None
    end_time = datetime.fromisoformat(end) if end else None

    if report_type == "full":
        result = reporter.generate_full_report(start_time, end_time)
    elif report_type == "usage":
        result = reporter.generate_usage_report(start_time, end_time)
    elif report_type == "safety":
        result = reporter.generate_safety_report(start_time, end_time)
    elif report_type == "lineage":
        result = reporter.generate_lineage_report()
    elif report_type == "inventory":
        result = reporter.generate_model_inventory()
    elif report_type == "integrity":
        result = reporter.generate_chain_integrity_report()
    else:
        msg = f"Unknown report type: {report_type}"
        raise click.UsageError(msg)

    _output_json(result)


@cli.command()
@click.option("--show-dag", is_flag=True, default=False, help="Show ASCII DAG visualization.")
@click.option("--model-id", default=None, help="Trace lineage for a specific model.")
@click.pass_context
def lineage(
    ctx: click.Context,
    show_dag: bool,
    model_id: str | None,
) -> None:
    """View model lineage information.

    Without options, shows a summary. Use --show-dag for ASCII visualization
    or --model-id to trace a specific model's lineage.
    """
    tracker = LineageTracker()

    if show_dag:
        click.echo(tracker.render_dag_ascii())
        return

    if model_id:
        try:
            lineage_data = tracker.get_model_lineage(model_id)
            model = lineage_data["model"]
            result: dict[str, Any] = {
                "model_name": model.model_name,
                "version": model.version,
                "deployed": model.deployed,
            }
            if lineage_data["training_run"]:
                run = lineage_data["training_run"]
                result["training_run_id"] = run.run_id
                result["datasets"] = [
                    {"name": ds.name, "version": ds.version} for ds in lineage_data["datasets"]
                ]
            _output_json(result)
        except KeyError as exc:
            click.echo(str(exc), err=True)
            ctx.exit(1)
        return

    _output_json(
        {
            "datasets": len(tracker.datasets),
            "training_runs": len(tracker.training_runs),
            "model_versions": len(tracker.model_versions),
            "dag_edges": len(tracker.get_dag_edges()),
        }
    )
