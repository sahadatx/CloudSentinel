"""Remediation and alert response lifecycle contracts."""

from collections.abc import Iterator
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.alerts.router import list_alerts
from app.alerts.service import emit_finding_alerts, emit_scan_alert, update_alert_status
from app.auth.dependencies import Principal
from app.core.database import Base, create_session_factory
from app.core.domain_errors import ConflictError
from app.core.models import Alert, AuditEvent, Finding, Organization, RemediationRequest, User
from app.operations.service import decide_remediation, record_audit


@pytest.fixture
def database() -> Iterator[Session]:
    engine = create_engine(
        "sqlite+pysqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    session = create_session_factory(engine)(info={"allow_unscoped": True})
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def _principal(organization_id: UUID, user_id: UUID) -> Principal:
    return Principal(
        {
            "sub": str(user_id),
            "mid": str(uuid4()),
            "org": str(organization_id),
            "sid": str(uuid4()),
            "role": "SECURITY_ANALYST",
        },
        {"alerts:read", "alerts:manage"},
    )


def test_finding_and_scan_alerts_are_deduplicated(database: Session) -> None:
    organization = Organization(name="Response Org", slug="response-org")
    database.add(organization)
    database.flush()
    finding = Finding(
        organization_id=organization.id,
        cloud_account_id=uuid4(),
        asset_id=uuid4(),
        scan_job_id=uuid4(),
        rule_id="AWS-S3-001",
        rule_version="1.0",
        category="Storage",
        title="Public bucket",
        description="The bucket is public.",
        remediation="Restrict public access.",
        severity="CRITICAL",
        region_code="us-east-1",
        status="OPEN",
    )
    emit_finding_alerts(database, finding, 91, is_new=True)
    emit_finding_alerts(database, finding, 91, is_new=False)

    alerts = list(database.scalars(select(Alert).order_by(Alert.alert_type)).all())
    assert {row.alert_type for row in alerts} == {"CRITICAL_FINDING", "HIGH_RISK_FINDING"}
    assert all(row.occurrence_count == 2 for row in alerts)
    assert database.scalar(select(Alert).where(Alert.alert_type == "FINDING_CREATED")) is None

    scan = SimpleNamespace(
        id=uuid4(), organization_id=organization.id, status="failed", errors_count=1
    )
    emit_scan_alert(database, scan)  # type: ignore[arg-type]
    emit_scan_alert(database, scan)  # type: ignore[arg-type]
    scan_alert = database.scalar(select(Alert).where(Alert.alert_type == "SCAN_FAILED"))
    assert scan_alert is not None
    assert scan_alert.occurrence_count == 2


def test_alert_list_is_tenant_scoped_and_lifecycle_is_audited(database: Session) -> None:
    organization = Organization(name="Alert Org", slug="alert-org")
    foreign_organization = Organization(name="Foreign Alert Org", slug="foreign-alert-org")
    user = User(email="alert@example.test", display_name="Alert User", password_hash="hash")
    database.add_all([organization, foreign_organization, user])
    database.flush()
    alerts = [
        Alert(
            organization_id=owner.id,
            deduplication_key=f"manual:{owner.id}",
            alert_type="SCAN_FAILED",
            source_type="SCAN",
            source_id=str(uuid4()),
            title="Scan failed",
            description="A scan failed.",
            severity="CRITICAL",
            status="OPEN",
        )
        for owner in (organization, foreign_organization)
    ]
    database.add_all(alerts)
    database.commit()

    result = list_alerts(_principal(organization.id, user.id), database)
    assert result.total == 1
    assert result.items[0].id == alerts[0].id

    update_alert_status(
        database,
        alerts[0],
        actor_user_id=user.id,
        status="ACKNOWLEDGED",
    )
    assert alerts[0].status == "ACKNOWLEDGED"
    assert database.scalar(
        select(AuditEvent).where(
            AuditEvent.organization_id == organization.id,
            AuditEvent.action == "ALERT_ACKNOWLEDGED",
        )
    )


def test_remediation_requires_separate_approver_and_pending_state(database: Session) -> None:
    request = RemediationRequest(
        organization_id=uuid4(),
        finding_id=uuid4(),
        requested_by_user_id=uuid4(),
        status="PENDING_APPROVAL",
        request_note="Apply the recommended manual fix.",
    )
    with pytest.raises(ConflictError, match="requester cannot"):
        decide_remediation(
            database,
            request,
            actor_user_id=request.requested_by_user_id,
            decision="APPROVED",
            note="self approval",
        )
    request.status = "COMPLETED"
    with pytest.raises(ConflictError, match="Only pending"):
        decide_remediation(
            database,
            request,
            actor_user_id=uuid4(),
            decision="APPROVED",
            note="not pending",
        )


def test_audit_events_redact_credentials_capture_context_and_are_append_only(
    database: Session,
) -> None:
    organization = Organization(name="Audit Org", slug="audit-org")
    user = User(email="audit@example.test", display_name="Audit User", password_hash="hash")
    database.add_all([organization, user])
    database.flush()
    database.info.update(
        audit_ip_address="192.0.2.10",
        audit_user_agent="test-agent",
        audit_request_id="req_test_123",
    )
    row = record_audit(
        database,
        organization_id=organization.id,
        actor_user_id=user.id,
        action="finding.status_changed",
        resource_type="finding",
        resource_id="FND-1",
        details={"api_token": "do-not-store", "to_status": "TRIAGED"},
        before={"status": "OPEN"},
    )
    database.commit()
    assert row.action == "FINDING_STATUS_CHANGED"
    assert row.actor_name == "Audit User"
    assert row.ip_address == "192.0.2.10"
    assert row.request_id == "req_test_123"
    assert row.before == {"status": "OPEN"}
    assert row.after == {"status": "TRIAGED"}
    assert row.details["api_token"] == "[REDACTED]"

    row.status = "FAILURE"
    with pytest.raises(ValueError, match="append-only"):
        database.flush()
