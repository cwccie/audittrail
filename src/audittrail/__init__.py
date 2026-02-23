"""AuditTrail - AI system governance logger with prompt, response, and model lineage tracking."""

from audittrail.access import AccessController, Role
from audittrail.compliance import ComplianceReporter
from audittrail.events import AuditEvent, EventType
from audittrail.lineage import Dataset, LineageTracker, ModelVersion, TrainingRun
from audittrail.logger import AuditLogger
from audittrail.query import QueryEngine
from audittrail.retention import RetentionManager, RetentionPolicy

__version__ = "0.1.0"

__all__ = [
    "AuditEvent",
    "AuditLogger",
    "AccessController",
    "ComplianceReporter",
    "Dataset",
    "EventType",
    "LineageTracker",
    "ModelVersion",
    "QueryEngine",
    "RetentionManager",
    "RetentionPolicy",
    "Role",
    "TrainingRun",
]
