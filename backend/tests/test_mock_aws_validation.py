"""Explicit local-only AWS validation mode and mock provider tests."""

from collections.abc import Iterator

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.cloud_accounts.aws_provider import (
    AwsProviderValidationError,
    MockAwsValidationProvider,
)
from app.cloud_accounts.service import create_cloud_account, validate_cloud_account
from app.core.database import Base, create_session_factory
from app.core.domain_errors import InvalidOperationError
from app.core.models import AuditEvent, CloudAccount, Organization, User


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
def mock_account(database: Session) -> tuple[Organization, User, CloudAccount]:
    organization = Organization(name="Mock Org", slug="mock-org")
    user = User(
        email="mock-admin@example.test",
        display_name="Mock Admin",
        password_hash="hash",
    )
    database.add_all([organization, user])
    database.flush()
    account, _external_id = create_cloud_account(
        database,
        organization_id=organization.id,
        created_by_user_id=user.id,
        name="Local Mock AWS",
        account_id="123456789012",
        role_arn="arn:aws:iam::123456789012:role/CloudSentinelReadOnly",
        regions=["us-east-1"],
    )
    return organization, user, account


def test_mock_provider_simulates_assume_role_identity_and_baseline_permissions() -> None:
    outcome = MockAwsValidationProvider().validate_connection(
        role_arn="arn:aws:iam::123456789012:role/CloudSentinelReadOnly",
        account_id="123456789012",
        external_id="external-id-for-test",
        region="us-east-1",
        session_name="mock-session",
    )
    assert outcome.validation_mode == "mock"
    assert outcome.actual_account_id == "123456789012"
    assert outcome.baseline_permissions_status == "simulated_passed"


@pytest.mark.parametrize(
    ("scenario", "error_code"),
    [
        ("assume_role_denied", "mock_assume_role_denied"),
        ("external_id_mismatch", "mock_external_id_mismatch"),
        ("identity_mismatch", "account_identity_mismatch"),
        ("permission_denied", "mock_baseline_permissions_denied"),
    ],
)
def test_mock_provider_can_simulate_connection_failures(scenario: str, error_code: str) -> None:
    with pytest.raises(AwsProviderValidationError) as caught:
        MockAwsValidationProvider(scenario).validate_connection(
            role_arn="arn:aws:iam::123456789012:role/CloudSentinelReadOnly",
            account_id="123456789012",
            external_id="external-id-for-test",
            region="us-east-1",
            session_name="mock-session",
        )
    assert caught.value.code == error_code


def test_mock_service_persists_mock_state_and_audit_without_secrets(
    database: Session, mock_account: tuple[Organization, User, CloudAccount]
) -> None:
    organization, user, account = mock_account
    validated = validate_cloud_account(
        database,
        organization_id=organization.id,
        account_id=account.id,
        actor_user_id=user.id,
        validation_mode="mock",
    )
    assert validated.connection_status == "connected"
    assert validated.validation_mode == "mock"
    event = database.scalar(
        select(AuditEvent).where(
            AuditEvent.resource_id == str(account.id),
            AuditEvent.action == "CLOUD_ACCOUNT_VALIDATED",
        )
    )
    assert event is not None
    assert event.details["validation_mode"] == "mock"
    assert event.details["baseline_permissions_status"] == "simulated_passed"
    assert account.external_id not in str(event.details)


def test_mock_service_persists_connection_error_and_mock_audit(
    database: Session, mock_account: tuple[Organization, User, CloudAccount]
) -> None:
    organization, user, account = mock_account
    with pytest.raises(InvalidOperationError, match="AWS role validation failed"):
        validate_cloud_account(
            database,
            organization_id=organization.id,
            account_id=account.id,
            actor_user_id=user.id,
            validation_mode="mock",
            mock_scenario="external_id_mismatch",
        )
    assert account.connection_status == "error"
    assert account.validation_mode == "mock"
    assert account.last_error_code == "mock_external_id_mismatch"
    event = database.scalar(
        select(AuditEvent).where(
            AuditEvent.resource_id == str(account.id),
            AuditEvent.action == "CLOUD_ACCOUNT_VALIDATION_FAILED",
        )
    )
    assert event is not None
    assert event.details["validation_mode"] == "mock"
    assert account.external_id not in str(event.details)


def test_mock_provider_rejects_wrong_role_account_and_blank_external_id() -> None:
    provider = MockAwsValidationProvider()
    with pytest.raises(InvalidOperationError, match="configured AWS account"):
        provider.validate_connection(
            role_arn="arn:aws:iam::999999999999:role/SomeRole",
            account_id="123456789012",
            external_id="external-id-for-test",
            region="us-east-1",
            session_name="mock-session",
        )
    with pytest.raises(AwsProviderValidationError, match="mock_external_id_mismatch"):
        provider.validate_connection(
            role_arn="arn:aws:iam::123456789012:role/CloudSentinelReadOnly",
            account_id="123456789012",
            external_id="",
            region="us-east-1",
            session_name="mock-session",
        )
