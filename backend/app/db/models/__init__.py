"""Models package re-exporting all approved domain entities."""

from backend.app.db.models.tenant import (
    Organization,
    User,
    Role,
    Permission,
    RolePermission,
    OrganizationMembership,
)
from backend.app.db.models.target import (
    Target,
    TargetAuthorization,
    SigningKey,
)
from backend.app.db.models.assessment import (
    TestSuite,
    TestCase,
    Assessment,
    TestExecution,
    ForensicTrace,
    Finding,
    Report,
    AuditLog,
)
from backend.app.db.models.forensics import (
    ForensicCheckpoint,
)
from backend.app.db.models.replay import (
    ReplaySession,
    ReplayComparison,
)
from backend.app.db.models.regression import (
    RegressionCase,
    RegressionCampaign,
    RegressionResult,
)
from backend.app.db.models.advisory import (
    AdvisoryReport,
)

__all__ = [
    "Organization",
    "User",
    "Role",
    "Permission",
    "RolePermission",
    "OrganizationMembership",
    "Target",
    "TargetAuthorization",
    "SigningKey",
    "TestSuite",
    "TestCase",
    "Assessment",
    "TestExecution",
    "ForensicTrace",
    "Finding",
    "Report",
    "AuditLog",
    "ForensicCheckpoint",
    "ReplaySession",
    "ReplayComparison",
    "RegressionCase",
    "RegressionCampaign",
    "RegressionResult",
    "AdvisoryReport",
]
