"""Role-based access control for audit log access."""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any


class Role(Enum):
    """Access control roles for audit trail operations."""

    ADMIN = "admin"
    AUDITOR = "auditor"
    VIEWER = "viewer"


# Permission matrix: which operations each role can perform
ROLE_PERMISSIONS: dict[Role, frozenset[str]] = {
    Role.ADMIN: frozenset(
        {
            "log_event",
            "read_events",
            "verify_chain",
            "generate_report",
            "manage_users",
            "manage_retention",
            "delete_data",
            "view_lineage",
            "modify_lineage",
        }
    ),
    Role.AUDITOR: frozenset(
        {
            "read_events",
            "verify_chain",
            "generate_report",
            "view_lineage",
        }
    ),
    Role.VIEWER: frozenset(
        {
            "read_events",
            "view_lineage",
        }
    ),
}


@dataclass
class AccessToken:
    """An access token bound to a user and role.

    Args:
        user_id: Identifier of the user.
        role: The role granted to this token.
        token_hash: SHA-256 hash of the raw token string.
        created_at: When the token was issued.
        expires_at: When the token expires (None for non-expiring).
        revoked: Whether this token has been revoked.
    """

    user_id: str
    role: Role
    token_hash: str
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    expires_at: datetime | None = None
    revoked: bool = False


class AccessController:
    """Manages role-based access control for audit trail operations.

    Provides token-based authentication with role-based authorization.
    All access grants and revocations are recorded for audit purposes.
    """

    def __init__(self) -> None:
        self._tokens: dict[str, AccessToken] = {}
        self._access_log: list[dict[str, Any]] = []

    def grant_access(
        self,
        user_id: str,
        role: Role,
        expires_at: datetime | None = None,
    ) -> str:
        """Grant access to a user by issuing a token.

        Args:
            user_id: Identifier of the user.
            role: The role to assign.
            expires_at: Optional expiration time for the token.

        Returns:
            The raw token string (must be stored securely by the caller).
        """
        raw_token = secrets.token_hex(32)
        token_hash = hashlib.sha256(raw_token.encode()).hexdigest()

        access_token = AccessToken(
            user_id=user_id,
            role=role,
            token_hash=token_hash,
            expires_at=expires_at,
        )

        self._tokens[token_hash] = access_token
        self._record_access_event("access_granted", user_id, role)
        return raw_token

    def revoke_access(self, user_id: str) -> int:
        """Revoke all tokens for a user.

        Args:
            user_id: Identifier of the user whose access to revoke.

        Returns:
            Number of tokens revoked.
        """
        revoked_count = 0
        for token in self._tokens.values():
            if token.user_id == user_id and not token.revoked:
                token.revoked = True
                revoked_count += 1

        if revoked_count > 0:
            self._record_access_event("access_revoked", user_id, None)

        return revoked_count

    def check_permission(self, raw_token: str, operation: str) -> bool:
        """Check if a token has permission for an operation.

        Args:
            raw_token: The raw token string to verify.
            operation: The operation to check permission for.

        Returns:
            True if the token is valid and authorized for the operation.
        """
        token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
        access_token = self._tokens.get(token_hash)

        if access_token is None:
            return False

        if access_token.revoked:
            return False

        if access_token.expires_at and datetime.now(UTC) > access_token.expires_at:
            return False

        allowed = ROLE_PERMISSIONS.get(access_token.role, frozenset())
        return operation in allowed

    def get_user_role(self, raw_token: str) -> Role | None:
        """Get the role associated with a token.

        Args:
            raw_token: The raw token string.

        Returns:
            The role, or None if the token is invalid.
        """
        token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
        access_token = self._tokens.get(token_hash)

        if access_token is None or access_token.revoked:
            return None

        if access_token.expires_at and datetime.now(UTC) > access_token.expires_at:
            return None

        return access_token.role

    def get_access_log(self) -> list[dict[str, Any]]:
        """Return the access control event log.

        Returns:
            List of access control events in chronological order.
        """
        return list(self._access_log)

    def _record_access_event(
        self,
        action: str,
        user_id: str,
        role: Role | None,
    ) -> None:
        """Record an access control event.

        Args:
            action: The action taken (granted, revoked, etc.).
            user_id: The user involved.
            role: The role involved (if applicable).
        """
        self._access_log.append(
            {
                "action": action,
                "user_id": user_id,
                "role": role.value if role else None,
                "timestamp": datetime.now(UTC).isoformat(),
            }
        )

    @property
    def active_tokens_count(self) -> int:
        """Return the count of non-revoked, non-expired tokens."""
        now = datetime.now(UTC)
        return sum(
            1
            for t in self._tokens.values()
            if not t.revoked and (t.expires_at is None or t.expires_at > now)
        )
