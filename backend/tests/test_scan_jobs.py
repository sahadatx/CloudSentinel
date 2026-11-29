"""Tenant-scoped scan request and lifecycle coverage."""

from collections.abc import Iterator
from uuid import uuid4

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.auth.dependencies import Principal
from app.core.database import Base, create_session_factory
from app.core.domain_errors import ConflictError, InvalidOperationError, NotFoundError
from app.core.models import CloudAccount, CloudRegion, Membership, Organization, Role, User
from app.scan_jobs.router import list_scans
from app.scan_jobs.service import create_scan_job, get_scan_job, request_scan_cancellation

ScanContext = tuple[
    Organization,
    User,
    Membership,
    CloudAccount,
    list[tuple[list[object], dict[str, object]]],
]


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


@pytest.fixture
def scan_context(database: Session, monkeypatch: pytest.MonkeyPatch) -> ScanContext:
    organization = Organization(name="Scan Org", slug="scan-org")
    role = Role(code="ORG_ADMIN", description="Organization administrator")
    user = User(email="scan-admin@example.test", display_name="Scan Admin", password_hash="hash")
    database.add_all([organization, role, user])
    database.flush()
    membership = Membership(organization_id=organization.id, user_id=user.id, role_id=role.id)
    database.add(membership)
    account = CloudAccount(
        organization_id=organization.id,
        created_by_user_id=user.id,
        name="Production",
        account_id="123456789012",
        role_arn="arn:aws:iam::123456789012:role/CloudSentinelReadOnly",
        external_id="an-external-id-for-tests-only",
        primary_region="us-east-1",
        connection_status="connected",
        validation_mode="real",
    )
    database.add(account)
    database.flush()
    database.add(
        CloudRegion(
            organization_id=organization.id, cloud_account_id=account.id, region_code="us-east-1"
        )
    )
    database.commit()
    queued: list[tuple[list[object], dict[str, object]]] = []
    monkeypatch.setattr(
        "app.scan_jobs.service.process_scan_job.apply_async",
        lambda args, task_id: queued.append((args, {"task_id": task_id})),
    )
    return organization, user, membership, account, queued


def test_scan_creation_queues_tenant_owned_work(
    database: Session, scan_context: ScanContext
) -> None:
    organization, user, membership, account, queued = scan_context
    job = create_scan_job(
        database,
        organization_id=organization.id,
        user_id=user.id,
        membership_id=membership.id,
        cloud_account_id=account.id,
        requested_regions=None,
        requested_resource_types=["s3_bucket"],
    )
    assert job.status == "queued"
    assert job.requested_regions == ["us-east-1"]
    assert job.requested_resource_types == ["s3_bucket"]
    assert queued == [([str(job.id)], {"task_id": str(job.id)})]


def test_scan_creation_rejects_unready_accounts_and_foreign_regions(
    database: Session, scan_context: ScanContext
) -> None:
    organization, user, membership, account, _queued = scan_context
    account.connection_status = "pending"
    database.commit()
    with pytest.raises(ConflictError, match="Validate the cloud account"):
        create_scan_job(
            database,
            organization_id=organization.id,
            user_id=user.id,
            membership_id=membership.id,
            cloud_account_id=account.id,
            requested_regions=None,
            requested_resource_types=None,
        )
    account.connection_status = "connected"
    database.commit()
    with pytest.raises(InvalidOperationError, match="enabled for this cloud account"):
        create_scan_job(
            database,
            organization_id=organization.id,
            user_id=user.id,
            membership_id=membership.id,
            cloud_account_id=account.id,
            requested_regions=["us-west-2"],
            requested_resource_types=None,
        )


def test_scan_creation_rejects_mock_validated_accounts(
    database: Session, scan_context: ScanContext
) -> None:
    organization, user, membership, account, queued = scan_context
    account.validation_mode = "mock"
    database.commit()
    with pytest.raises(ConflictError, match="Mock-validated"):
        create_scan_job(
            database,
            organization_id=organization.id,
            user_id=user.id,
            membership_id=membership.id,
            cloud_account_id=account.id,
            requested_regions=None,
            requested_resource_types=["s3_bucket"],
        )
    assert queued == []


def test_scan_reads_cancellation_and_status_counts_are_tenant_scoped(
    database: Session, scan_context: ScanContext
) -> None:
    organization, user, membership, account, _queued = scan_context
    job = create_scan_job(
        database,
        organization_id=organization.id,
        user_id=user.id,
        membership_id=membership.id,
        cloud_account_id=account.id,
        requested_regions=None,
        requested_resource_types=["s3_bucket"],
    )
    principal = Principal(
        {
            "sub": str(user.id),
            "mid": str(membership.id),
            "org": str(organization.id),
            "sid": str(uuid4()),
            "role": "ORG_ADMIN",
        },
        {"scans:read"},
    )
    page = list_scans(principal, database, offset=0, limit=50)
    assert page.total == 1
    assert page.status_counts == {"queued": 1}
    filtered = list_scans(
        principal,
        database,
        offset=0,
        limit=50,
        status="queued",
        cloud_account_id=account.id,
        search="Production",
    )
    assert filtered.total == 1 and filtered.items[0].id == job.id
    missing = list_scans(principal, database, offset=0, limit=50, search="no-match")
    assert missing.total == 0 and missing.items == []
    with pytest.raises(NotFoundError):
        get_scan_job(database, uuid4(), job.id)
    cancelled = request_scan_cancellation(database, organization_id=organization.id, job_id=job.id)
    assert cancelled.status == "cancelling"
    with pytest.raises(ConflictError, match="Only queued or running"):
        request_scan_cancellation(database, organization_id=organization.id, job_id=job.id)
