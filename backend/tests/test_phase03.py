"""Organization, membership, team, and AWS account management tests."""

from collections.abc import Iterator
from typing import Any

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.auth.security import verify_password
from app.cloud_accounts.aws_provider import validate_role_arn as validate_role_arn
from app.cloud_accounts.schemas import CloudAccountCreated, CloudAccountRead, CloudAccountUpdate
from app.cloud_accounts.service import (
    create_cloud_account,
    disable_cloud_account,
    normalize_regions,
    rotate_external_id,
    update_cloud_account,
    validate_cloud_account,
)
from app.core.database import Base, create_session_factory
from app.core.domain_errors import InvalidOperationError
from app.core.models import (
    AuditEvent,
    CloudAccount,
    CloudRegion,
    Membership,
    Organization,
    Role,
    Team,
    TeamMembership,
    User,
    UserInvitation,
)
from app.organizations.bootstrap import bootstrap_organization
from app.organizations.schemas import OrganizationUpdate
from app.users.service import (
    accept_invitation,
    create_invitation,
    set_membership_active,
    update_membership_role,
)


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
def organization_and_roles(database: Session) -> tuple[Organization, dict[str, Role]]:
    organization = Organization(name="Example Org", slug="example-org")
    roles = {
        code: Role(code=code, description=code.replace("_", " ").title())
        for code in ("SUPER_ADMIN", "ORG_ADMIN", "SECURITY_ANALYST", "VIEWER")
    }
    database.add_all([organization, *roles.values()])
    database.commit()
    return organization, roles


def test_operator_bootstrap_creates_org_and_scoped_admin(
    database: Session, organization_and_roles: tuple[Organization, dict[str, Role]]
) -> None:
    del organization_and_roles
    organization = bootstrap_organization(
        database,
        name="New Org",
        slug="new-org",
        email="owner@example.test",
        display_name="Owner",
        password="a-long-bootstrap-password",
    )
    membership = database.scalar(
        select(Membership).where(Membership.organization_id == organization.id)
    )
    assert membership is not None
    assert database.get(Role, membership.role_id).code == "SUPER_ADMIN"  # type: ignore[union-attr]


def test_organization_date_time_format_accepts_supported_formats() -> None:
    for value in ("YYYY-MM-DD HH:mm", "MM/DD/YYYY hh:mm A", "DD/MM/YYYY HH:mm"):
        assert OrganizationUpdate(date_time_format=value).date_time_format == value


def test_organization_date_time_format_rejects_unsupported_formats() -> None:
    with pytest.raises(ValueError, match="supported organization formats"):
        OrganizationUpdate(date_time_format="YYYY.MM.DD")


def test_invitation_is_digest_only_and_single_use(
    database: Session, organization_and_roles: tuple[Organization, dict[str, Role]]
) -> None:
    organization, roles = organization_and_roles
    issuer = User(email="admin@example.test", display_name="Admin", password_hash="existing-hash")
    database.add(issuer)
    database.flush()
    database.add(
        Membership(
            organization_id=organization.id, user_id=issuer.id, role_id=roles["ORG_ADMIN"].id
        )
    )
    database.commit()

    invitation, token = create_invitation(
        database,
        organization_id=organization.id,
        invited_by_user_id=issuer.id,
        email="new-user@example.test",
        display_name="New User",
        role_code="SECURITY_ANALYST",
    )
    assert invitation.token_digest != token
    assert token not in invitation.token_digest
    accept_invitation(database, token=token, password="a-strong-invitation-password")
    user = database.scalar(select(User).where(User.email == "new-user@example.test"))
    assert user is not None and verify_password("a-strong-invitation-password", user.password_hash)
    membership = database.scalar(
        select(Membership).where(
            Membership.organization_id == organization.id, Membership.user_id == user.id
        )
    )
    assert membership is not None and membership.role_id == roles["SECURITY_ANALYST"].id
    assert database.get(UserInvitation, invitation.id).accepted_at is not None  # type: ignore[union-attr]
    with pytest.raises(InvalidOperationError):
        accept_invitation(database, token=token, password="a-different-password")


def test_last_active_organization_admin_cannot_be_demoted_or_disabled(
    database: Session, organization_and_roles: tuple[Organization, dict[str, Role]]
) -> None:
    organization, roles = organization_and_roles
    user = User(email="only-admin@example.test", display_name="Admin", password_hash="hash")
    database.add(user)
    database.flush()
    database.add(
        Membership(organization_id=organization.id, user_id=user.id, role_id=roles["ORG_ADMIN"].id)
    )
    database.commit()

    with pytest.raises(InvalidOperationError, match="retain at least one"):
        set_membership_active(
            database, organization_id=organization.id, user_id=user.id, is_active=False
        )
    with pytest.raises(InvalidOperationError, match="retain at least one"):
        update_membership_role(
            database,
            organization_id=organization.id,
            user_id=user.id,
            role_code="VIEWER",
        )


def test_team_membership_and_cloud_account_are_organization_owned(
    database: Session, organization_and_roles: tuple[Organization, dict[str, Role]]
) -> None:
    organization, roles = organization_and_roles
    user = User(email="member@example.test", display_name="Member", password_hash="hash")
    database.add(user)
    database.flush()
    database.add(
        Membership(organization_id=organization.id, user_id=user.id, role_id=roles["VIEWER"].id)
    )
    database.commit()
    team = Team(organization_id=organization.id, name="Security")
    database.add(team)
    database.flush()
    database.add(TeamMembership(organization_id=organization.id, team_id=team.id, user_id=user.id))
    account, external_id = create_cloud_account(
        database,
        organization_id=organization.id,
        created_by_user_id=user.id,
        name="Production",
        environment="Production",
        account_id="123456789012",
        role_arn="arn:aws:iam::123456789012:role/CloudSentinelReadOnly",
        regions=["us-east-1", "eu-west-1"],
    )
    assert account.external_id == external_id
    assert account.environment == "Production"
    assert account.primary_region == "us-east-1"
    with pytest.raises(InvalidOperationError, match="primary region"):
        create_cloud_account(
            database,
            organization_id=organization.id,
            created_by_user_id=user.id,
            name="Invalid region mapping",
            environment="Testing",
            account_id="999999999999",
            primary_region="eu-west-1",
            role_arn="arn:aws:iam::999999999999:role/CloudSentinelReadOnly",
            regions=["us-east-1"],
        )
    assert len(external_id) >= 40
    safe_view = CloudAccountRead.model_validate(account)
    assert not hasattr(safe_view, "external_id")
    created_view = CloudAccountCreated.model_validate(
        {**safe_view.model_dump(), "external_id": external_id}
    )
    assert created_view.external_id == external_id
    assert CloudAccountUpdate(environment=None).environment is None
    assert database.scalar(select(TeamMembership.id)) is not None
    regions = database.scalars(
        select(CloudRegion).where(CloudRegion.cloud_account_id == account.id)
    ).all()
    assert {region.region_code for region in regions} == {"us-east-1", "eu-west-1"}

    disabled = disable_cloud_account(
        database,
        organization_id=organization.id,
        account_id=account.id,
        actor_user_id=user.id,
    )
    assert disabled.connection_status == "disabled"
    assert disabled.external_id == external_id


def test_cloud_account_can_be_registered_before_aws_role_setup(
    database: Session, organization_and_roles: tuple[Organization, dict[str, Role]]
) -> None:
    organization, roles = organization_and_roles
    user = User(email="cloud-admin@example.test", display_name="Cloud Admin", password_hash="hash")
    database.add(user)
    database.flush()
    database.add(
        Membership(organization_id=organization.id, user_id=user.id, role_id=roles["ORG_ADMIN"].id)
    )
    database.commit()
    account, initial_external_id = create_cloud_account(
        database,
        organization_id=organization.id,
        created_by_user_id=user.id,
        name="Pending account",
        account_id="555555555555",
        primary_region="us-east-1",
        role_arn=None,
        regions=["us-east-1"],
    )
    assert account.connection_status == "pending"
    assert account.role_arn is None
    with pytest.raises(InvalidOperationError, match="Configure an IAM role"):
        validate_cloud_account(
            database,
            organization_id=organization.id,
            account_id=account.id,
            actor_user_id=user.id,
        )

    rotated, external_id = rotate_external_id(
        database,
        organization_id=organization.id,
        account_id=account.id,
        actor_user_id=user.id,
    )
    assert rotated.external_id == external_id
    assert external_id != initial_external_id
    assert rotated.connection_status == "pending"
    audit = database.scalar(
        select(AuditEvent).where(AuditEvent.action == "CLOUD_ACCOUNT_EXTERNAL_ID_ROTATED")
    )
    assert audit is not None and external_id not in str(audit.details)


def test_role_arn_regions_and_sts_account_validation(
    database: Session, organization_and_roles: tuple[Organization, dict[str, Role]]
) -> None:
    organization, roles = organization_and_roles
    user = User(email="aws-admin@example.test", display_name="AWS Admin", password_hash="hash")
    database.add(user)
    database.flush()
    database.add(
        Membership(organization_id=organization.id, user_id=user.id, role_id=roles["ORG_ADMIN"].id)
    )
    database.commit()
    account, _external_id = create_cloud_account(
        database,
        organization_id=organization.id,
        created_by_user_id=user.id,
        name="Production",
        account_id="123456789012",
        primary_region="eu-west-1",
        role_arn="arn:aws:iam::123456789012:role/CloudSentinelReadOnly",
        regions=["us-east-1", "eu-west-1"],
    )
    old_role_arn = account.role_arn
    new_role_arn = "arn:aws:iam::123456789012:role/CloudSentinelReadOnlyV2"
    update_cloud_account(
        database,
        organization_id=organization.id,
        account_id=account.id,
        actor_user_id=user.id,
        changes={"role_arn": new_role_arn},
    )
    role_event = database.scalar(
        select(AuditEvent).where(AuditEvent.action == "CLOUD_ACCOUNT_ROLE_UPDATED")
    )
    assert role_event is not None
    before = role_event.details["before"]
    after = role_event.details["after"]
    assert isinstance(before, dict) and before["role_arn"] == old_role_arn
    assert isinstance(after, dict) and after["role_arn"] == new_role_arn
    assert account.external_id not in str(role_event.details)

    with pytest.raises(InvalidOperationError):
        validate_role_arn("arn:aws:iam::999999999999:role/CloudSentinel", "123456789012")
    with pytest.raises(InvalidOperationError):
        normalize_regions(["us-east-1", "us-east-1"])

    class FakeSts:
        def assume_role(self, **_kwargs: Any) -> dict[str, Any]:
            return {
                "Credentials": {
                    "AccessKeyId": "temporary-key",
                    "SecretAccessKey": "temporary-secret",
                    "SessionToken": "temporary-token",
                }
            }

        def get_caller_identity(self) -> dict[str, str]:
            return {"Account": "123456789012"}

    created_clients: list[dict[str, Any]] = []

    def factory(_service: str, **kwargs: Any) -> FakeSts:
        created_clients.append(kwargs)
        return FakeSts()

    validated = validate_cloud_account(
        database,
        organization_id=organization.id,
        account_id=account.id,
        sts_client_factory=factory,
    )
    assert validated.connection_status == "connected"
    assert validated.validation_mode == "real"
    assert created_clients[0]["region_name"] == "eu-west-1"
    assert "aws_access_key_id" in created_clients[1]
    assert "temporary-secret" not in repr(validated.__dict__)

    class WrongAccountSts(FakeSts):
        def get_caller_identity(self) -> dict[str, str]:
            return {"Account": "000000000000"}

    with pytest.raises(InvalidOperationError, match="does not match"):
        validate_cloud_account(
            database,
            organization_id=organization.id,
            account_id=account.id,
            sts_client_factory=lambda *_args, **_kwargs: WrongAccountSts(),
        )
    assert database.get(CloudAccount, account.id).connection_status == "error"  # type: ignore[union-attr]
