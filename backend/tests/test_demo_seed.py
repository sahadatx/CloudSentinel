"""Tests for safe, tenant-scoped development demo data."""

from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session

from app.core.database import Base
from app.core.models import (
    Asset,
    AssetRelationship,
    AuditEvent,
    CloudAccount,
    CloudRegion,
    ComplianceAssessment,
    ComplianceControl,
    ComplianceFramework,
    Finding,
    FindingComplianceControl,
    FindingEvent,
    FindingEvidence,
    Membership,
    Notification,
    Organization,
    RemediationRequest,
    Report,
    RiskScore,
    Role,
    ScanJob,
    Team,
    TeamMembership,
    User,
    UserInvitation,
)
from app.demo_seed import DEMO_MARKER, seed_demo_data


def test_demo_seed_populates_console_tables_once_and_keeps_auth_artifacts_empty() -> None:
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine, info={"allow_unscoped": True}) as system_session:
        role = Role(code="SUPER_ADMIN", description="Test role")
        organization = Organization(name="Demo Org", slug="demo-org")
        user = User(
            email="admin@example.test",
            display_name="Demo Admin",
            password_hash="test-only-not-a-real-login-hash",
        )
        system_session.add_all([role, organization, user])
        system_session.flush()
        system_session.add(
            Membership(
                organization_id=organization.id,
                user_id=user.id,
                role_id=role.id,
            )
        )
        framework = ComplianceFramework(
            code="CIS_AWS_FOUNDATIONS", name="CIS AWS Foundations", version="UNRESOLVED"
        )
        system_session.add(framework)
        system_session.flush()
        system_session.add(
            ComplianceControl(
                framework_id=framework.id,
                control_code="4.1",
                title="Public SSH ingress",
            )
        )
        system_session.commit()
        tenant_id = organization.id

    with Session(engine, info={"tenant_id": tenant_id}) as tenant_session:
        assert seed_demo_data(
            tenant_session, organization_slug="demo-org", admin_email="ADMIN@example.test"
        )
        tenant_session.commit()

        assert not seed_demo_data(
            tenant_session, organization_slug="demo-org", admin_email="admin@example.test"
        )
        tenant_session.commit()

        expected_rows = {
            CloudAccount: 1,
            CloudRegion: 2,
            ScanJob: 1,
            Asset: 4,
            AssetRelationship: 1,
            Team: 1,
            TeamMembership: 1,
            Finding: 2,
            FindingEvent: 2,
            FindingEvidence: 2,
            FindingComplianceControl: 1,
            ComplianceAssessment: 2,
            RiskScore: 2,
            RemediationRequest: 1,
            Report: 1,
            Notification: 1,
            AuditEvent: 1,
            UserInvitation: 1,
        }
        for model, expected_count in expected_rows.items():
            assert tenant_session.scalar(select(func.count()).select_from(model)) == expected_count

        findings = list(tenant_session.scalars(select(Finding)).all())
        assert all("DEMO" in finding.title for finding in findings)
        assert all(DEMO_MARKER in finding.description for finding in findings)
        invitation = tenant_session.scalar(select(UserInvitation))
        assert invitation is not None
        assert invitation.revoked_at is not None
        assert invitation.expires_at < invitation.revoked_at
        for table_name in ("refresh_sessions", "refresh_tokens"):
            table = Base.metadata.tables[table_name]
            assert tenant_session.execute(select(func.count()).select_from(table)).scalar_one() == 0

    engine.dispose()


def test_demo_seed_requires_matching_tenant_session() -> None:
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine, info={"allow_unscoped": True}) as session:
        organization = Organization(name="Demo Org", slug="demo-org")
        role = Role(code="SUPER_ADMIN", description="Test role")
        user = User(email="admin@example.test", display_name="Demo Admin", password_hash="unused")
        session.add_all([organization, role, user])
        session.flush()
        session.add(Membership(organization_id=organization.id, user_id=user.id, role_id=role.id))
        session.commit()

        with Session(engine, info={"tenant_id": user.id}) as wrong_tenant_session:
            try:
                seed_demo_data(
                    wrong_tenant_session,
                    organization_slug="demo-org",
                    admin_email="admin@example.test",
                )
            except ValueError as error:
                assert "not scoped" in str(error)
            else:
                raise AssertionError("seed must reject a mismatched tenant context")
    engine.dispose()
