"""Tests for role-based access control."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from audittrail.access import ROLE_PERMISSIONS, AccessController, Role


class TestRole:
    """Tests for Role enum and permission matrix."""

    def test_all_roles_have_permissions(self) -> None:
        """Every role has a defined permission set."""
        for role in Role:
            assert role in ROLE_PERMISSIONS

    def test_admin_has_all_permissions(self) -> None:
        """Admin role has the broadest permission set."""
        admin_perms = ROLE_PERMISSIONS[Role.ADMIN]
        assert "log_event" in admin_perms
        assert "manage_users" in admin_perms
        assert "delete_data" in admin_perms

    def test_viewer_has_limited_permissions(self) -> None:
        """Viewer role has read-only permissions."""
        viewer_perms = ROLE_PERMISSIONS[Role.VIEWER]
        assert "read_events" in viewer_perms
        assert "log_event" not in viewer_perms
        assert "manage_users" not in viewer_perms

    def test_auditor_permissions(self) -> None:
        """Auditor role can read and verify but not modify."""
        auditor_perms = ROLE_PERMISSIONS[Role.AUDITOR]
        assert "read_events" in auditor_perms
        assert "verify_chain" in auditor_perms
        assert "generate_report" in auditor_perms
        assert "log_event" not in auditor_perms


class TestAccessController:
    """Tests for AccessController token management."""

    def test_grant_access_returns_token(self) -> None:
        """Granting access returns a token string."""
        controller = AccessController()
        token = controller.grant_access("user-001", Role.ADMIN)
        assert isinstance(token, str)
        assert len(token) == 64  # hex(32 bytes)

    def test_check_permission_valid(self) -> None:
        """Valid tokens pass permission checks."""
        controller = AccessController()
        token = controller.grant_access("user-001", Role.ADMIN)
        assert controller.check_permission(token, "log_event") is True
        assert controller.check_permission(token, "read_events") is True

    def test_check_permission_denied(self) -> None:
        """Tokens are denied operations outside their role."""
        controller = AccessController()
        token = controller.grant_access("user-001", Role.VIEWER)
        assert controller.check_permission(token, "read_events") is True
        assert controller.check_permission(token, "log_event") is False
        assert controller.check_permission(token, "delete_data") is False

    def test_invalid_token_denied(self) -> None:
        """Invalid tokens are denied all operations."""
        controller = AccessController()
        assert controller.check_permission("invalid-token", "read_events") is False

    def test_revoke_access(self) -> None:
        """Revoked tokens are denied all operations."""
        controller = AccessController()
        token = controller.grant_access("user-001", Role.ADMIN)
        assert controller.check_permission(token, "read_events") is True

        revoked = controller.revoke_access("user-001")
        assert revoked == 1
        assert controller.check_permission(token, "read_events") is False

    def test_expired_token_denied(self) -> None:
        """Expired tokens are denied all operations."""
        controller = AccessController()
        expired_time = datetime.now(UTC) - timedelta(hours=1)
        token = controller.grant_access("user-001", Role.ADMIN, expires_at=expired_time)
        assert controller.check_permission(token, "read_events") is False

    def test_get_user_role(self) -> None:
        """User role can be retrieved from a valid token."""
        controller = AccessController()
        token = controller.grant_access("user-001", Role.AUDITOR)
        assert controller.get_user_role(token) == Role.AUDITOR

    def test_get_user_role_revoked(self) -> None:
        """Revoked token returns None for role."""
        controller = AccessController()
        token = controller.grant_access("user-001", Role.ADMIN)
        controller.revoke_access("user-001")
        assert controller.get_user_role(token) is None

    def test_access_log_recorded(self) -> None:
        """Access grants and revocations are logged."""
        controller = AccessController()
        controller.grant_access("user-001", Role.ADMIN)
        controller.revoke_access("user-001")

        log = controller.get_access_log()
        assert len(log) == 2
        assert log[0]["action"] == "access_granted"
        assert log[1]["action"] == "access_revoked"

    def test_active_tokens_count(self) -> None:
        """Active token count reflects non-revoked, non-expired tokens."""
        controller = AccessController()
        controller.grant_access("user-001", Role.ADMIN)
        controller.grant_access("user-002", Role.VIEWER)
        assert controller.active_tokens_count == 2

        controller.revoke_access("user-001")
        assert controller.active_tokens_count == 1
