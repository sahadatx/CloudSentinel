"""Phase 02 database, password/token, and tenant-isolation tests."""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from secrets import token_urlsafe
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import String, create_engine, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Mapped, Session, mapped_column
from sqlalchemy.pool import StaticPool

from app.auth.dependencies import Principal, require_permission
from app.auth.recovery import create_recovery_request, recovery_rate_limit_keys
from app.auth.security import (
    create_access_token,
    decode_access_token,
    digest_refresh_token,
    hash_password,
    verify_password,
)
from app.auth.service import (
    AuthenticationFailure,
    authenticate,
    force_change_password,
    reset_password,
    rotate_session,
    validate_password_reset_token,
)
from app.core.config import Settings
from app.core.database import (
    Base,
    TenantContextRequired,
    TenantOwned,
    create_database_engine,
    create_session_factory,
)
from app.core.models import (
    LOCKED_ROLE_CODES,
    Membership,
    Organization,
    PasswordResetToken,
    Permission,
    RefreshSession,
    RefreshToken,
    Role,
    RolePermission,
    User,
)


class TenantFixture(TenantOwned, Base):
    """Test-only tenant table for enforcing ORM organization scope."""

    __tablename__ = "test_tenant_records"
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    value: Mapped[str] = mapped_column(String(80), nullable=False)


def _test_settings() -> Settings:
    """Build isolated test configuration with an ephemeral signing key."""
    return Settings(app_env="test", jwt_signing_key=token_urlsafe(48))


@pytest.fixture
def database() -> Iterator[Session]:
    engine = create_engine(
        "sqlite+pysqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session = create_session_factory(engine)(info={"allow_unscoped": True})
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def test_locked_role_catalog_and_schema_exist(database: Session) -> None:
    assert set(LOCKED_ROLE_CODES) == {
        "SUPER_ADMIN",
        "ORG_ADMIN",
        "SECURITY_ADMIN",
        "SECURITY_ANALYST",
        "CLOUD_ENGINEER",
        "AUDITOR",
        "VIEWER",
    }
    assert {"organizations", "users", "memberships", "roles", "permissions"}.issubset(
        Base.metadata.tables
    )
    with pytest.raises(IntegrityError):
        database.add(Role(code="UNLOCKED_ROLE", description="not allowed"))
        database.flush()


def test_database_factory_selects_the_installed_postgres_driver() -> None:
    engine = create_database_engine(
        Settings(app_env="test", database_url="postgresql://example:example@localhost/db")
    )
    assert engine is not None
    assert engine.dialect.name == "postgresql"
    assert engine.dialect.driver == "psycopg"
    engine.dispose()


def test_tenant_session_requires_scope_and_filters_reads(database: Session) -> None:
    org_a, org_b = uuid4(), uuid4()
    database.add_all(
        [
            Organization(id=org_a, name="A", slug="org-a"),
            Organization(id=org_b, name="B", slug="org-b"),
        ]
    )
    database.commit()
    database.add_all(
        [
            TenantFixture(organization_id=org_a, value="a"),
            TenantFixture(organization_id=org_b, value="b"),
        ]
    )
    database.commit()

    database.info.pop("allow_unscoped", None)
    with pytest.raises(TenantContextRequired):
        database.scalars(select(TenantFixture)).all()
    database.info["tenant_id"] = org_a
    assert [row.value for row in database.scalars(select(TenantFixture)).all()] == ["a"]


def test_tenant_session_rejects_cross_organization_writes(database: Session) -> None:
    org_a = uuid4()
    database.info.pop("allow_unscoped", None)
    database.info["tenant_id"] = org_a
    database.add(TenantFixture(organization_id=uuid4(), value="cross-tenant"))
    with pytest.raises(TenantContextRequired):
        database.flush()


def test_password_hashing_and_access_token_claims() -> None:
    settings = _test_settings()
    hashed = hash_password("correct-horse-battery-staple")
    assert hashed != "correct-horse-battery-staple"
    assert verify_password("correct-horse-battery-staple", hashed)
    assert not verify_password("wrong", hashed)

    expected_ids = [uuid4() for _ in range(4)]
    token = create_access_token(
        settings,
        user_id=expected_ids[0],
        membership_id=expected_ids[1],
        organization_id=expected_ids[2],
        role_code="VIEWER",
        permissions=["assets:read"],
        session_id=expected_ids[3],
    )
    claims = decode_access_token(settings, token)
    assert claims["sub"] == str(expected_ids[0])
    assert claims["org"] == str(expected_ids[2])
    assert claims["permissions"] == ["assets:read"]


def test_permission_dependencies_allow_only_explicit_grants() -> None:
    principal = Principal(
        {
            "sub": str(uuid4()),
            "mid": str(uuid4()),
            "org": str(uuid4()),
            "sid": str(uuid4()),
            "role": "VIEWER",
        },
        {"assets:read"},
    )
    assert require_permission("assets:read")(principal) is principal
    with pytest.raises(HTTPException) as denied:
        require_permission("findings:suppress")(principal)
    assert denied.value.status_code == 403
    principal.force_password_change = True
    with pytest.raises(HTTPException) as forced:
        require_permission("assets:read")(principal)
    assert forced.value.status_code == 403


def test_authentication_and_refresh_token_reuse_revokes_session(database: Session) -> None:
    settings = _test_settings()
    org = Organization(name="Example", slug="example")
    role = Role(code="VIEWER", description="Read only")
    permission = Permission(code="assets:read", description="Read assets")
    user = User(
        email="analyst@example.test",
        display_name="Analyst",
        password_hash=hash_password("strong-password"),
    )
    database.add_all([org, role, permission, user])
    database.flush()
    membership = Membership(
        organization_id=org.id,
        user_id=user.id,
        role_id=role.id,
    )
    database.add_all([membership, RolePermission(role_id=role.id, permission_id=permission.id)])
    database.commit()

    response, refresh_token, _csrf = authenticate(
        database,
        settings,
        email="analyst@example.test",
        organization_slug="example",
        password="strong-password",
        remember_session=True,
    )
    claims = decode_access_token(settings, response.access_token)
    assert response.user.role == "VIEWER"
    assert response.user.permissions == ["assets:read"]
    assert claims["org"] == str(org.id)
    token_digest = digest_refresh_token(refresh_token)
    row = database.scalar(select(RefreshToken).where(RefreshToken.token_digest == token_digest))
    assert row is not None
    assert row.token_digest != refresh_token

    rotated, replacement, _csrf2 = rotate_session(database, settings, refresh_token=refresh_token)
    assert rotated.user.id == response.user.id
    assert replacement != refresh_token
    with pytest.raises(AuthenticationFailure):
        rotate_session(database, settings, refresh_token=refresh_token)
    session_row = database.scalar(select(RefreshSession))
    assert session_row is not None and session_row.revoked_at is not None
    assert response.remember_session is True
    assert rotated.remember_session is True


def test_login_failures_share_one_exception(database: Session) -> None:
    with pytest.raises(AuthenticationFailure):
        authenticate(
            database,
            _test_settings(),
            email="missing@example.test",
            organization_slug="missing",
            password="wrong",
        )


def test_password_recovery_stores_only_digest_and_revokes_previous_token(
    database: Session,
) -> None:
    user = User(
        email="recovery@example.test",
        display_name="Recovery User",
        password_hash=hash_password("strong-password"),
    )
    database.add(user)
    database.commit()
    settings = _test_settings()

    first = create_recovery_request(database, settings, user.email)
    assert first is not None
    first_row = database.scalar(select(PasswordResetToken))
    assert first_row is not None
    assert first_row.token_digest == sha256(first.token.encode("utf-8")).hexdigest()
    assert first.token not in first_row.token_digest
    missing = create_recovery_request(database, settings, "unknown@example.test")
    assert missing is None

    second = create_recovery_request(database, settings, user.email)
    assert second is not None and second.token != first.token
    database.refresh(first_row)
    assert first_row.revoked_at is not None
    email_key, ip_key = recovery_rate_limit_keys(settings, user.email, "127.0.0.1")
    assert user.email not in email_key
    assert "127.0.0.1" not in ip_key


def test_password_reset_is_one_time_and_revokes_existing_sessions(database: Session) -> None:
    settings = _test_settings()
    user = User(
        email="reset@example.test",
        display_name="Reset User",
        password_hash=hash_password("initial-password-123"),
    )
    database.add(user)
    database.commit()
    org = Organization(name="Reset Org", slug="reset-org")
    role = Role(code="VIEWER", description="Read only")
    database.add_all([org, role])
    database.flush()
    membership = Membership(organization_id=org.id, user_id=user.id, role_id=role.id)
    database.add(membership)
    database.flush()
    auth_session = RefreshSession(
        organization_id=org.id,
        user_id=user.id,
        membership_id=membership.id,
        expires_at=datetime.now(UTC) + timedelta(days=1),
    )
    database.add(auth_session)
    database.commit()

    delivery = create_recovery_request(database, settings, user.email)
    assert delivery is not None
    assert validate_password_reset_token(database, delivery.token)
    reset_password(database, delivery.token, "replacement-password-456")
    database.refresh(user)
    database.refresh(auth_session)
    assert verify_password("replacement-password-456", user.password_hash)
    assert auth_session.revoked_at is not None
    assert not validate_password_reset_token(database, delivery.token)
    with pytest.raises(AuthenticationFailure):
        reset_password(database, delivery.token, "another-password-789")


def test_forced_password_change_updates_identity_and_keeps_current_session(
    database: Session,
) -> None:
    user = User(
        email="forced@example.test",
        display_name="Forced User",
        password_hash=hash_password("temporary-password-123"),
        force_password_change=True,
    )
    org = Organization(name="Forced Org", slug="forced-org")
    role = Role(code="VIEWER", description="Read only")
    database.add_all([user, org, role])
    database.flush()
    membership = Membership(organization_id=org.id, user_id=user.id, role_id=role.id)
    database.add(membership)
    database.flush()
    current = RefreshSession(
        organization_id=org.id,
        user_id=user.id,
        membership_id=membership.id,
        expires_at=datetime.now(UTC) + timedelta(days=1),
    )
    other = RefreshSession(
        organization_id=org.id,
        user_id=user.id,
        membership_id=membership.id,
        expires_at=datetime.now(UTC) + timedelta(days=1),
    )
    database.add_all([current, other])
    database.commit()

    force_change_password(
        database,
        user_id=user.id,
        session_id=current.id,
        current_password="temporary-password-123",
        new_password="permanent-password-456",
    )
    database.refresh(user)
    database.refresh(current)
    database.refresh(other)
    assert user.force_password_change is False
    assert verify_password("permanent-password-456", user.password_hash)
    assert current.revoked_at is None
    assert other.revoked_at is not None
