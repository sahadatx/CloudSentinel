from collections.abc import Iterator
from uuid import uuid4

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.auth.dependencies import Principal
from app.core.database import Base, create_session_factory
from app.core.models import Asset, CloudAccount, Organization, User
from app.dashboard.router import calculate_security_score
from app.search.router import SEARCH_TYPES, _rank, search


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


def test_security_score_requires_both_canonical_assessments() -> None:
    assert calculate_security_score(None, 82) == (None, None)
    assert calculate_security_score(72, None) == (None, None)


def test_security_score_uses_backend_model_and_band() -> None:
    assert calculate_security_score(91, 82) == (53, "ELEVATED")
    assert calculate_security_score(20, 100) == (92, "STRONG")


def test_search_ranking_prefers_exact_id_then_name_then_prefix() -> None:
    assert _rank("FND-123", "FND-123", "Public bucket", "public bucket") == 1000
    assert _rank("Public bucket", "FND-123", "Public bucket", "public bucket") == 900
    assert _rank("FND", "FND-123", "Public bucket", "public bucket") == 700
    assert _rank("bucket", "FND-123", "Public bucket", "public bucket") == 500
    assert _rank("bucket", "FND-123", "Public bucket", "bucket permission") == 500


def test_search_scopes_are_supported_entities_only() -> None:
    assert SEARCH_TYPES == {
        "asset",
        "finding",
        "cloud_account",
        "policy",
        "compliance_control",
        "scan",
        "user",
        "team",
        "report",
    }


def test_global_search_enforces_organization_scope_and_permissions(
    database: Session,
) -> None:
    organization = Organization(name="Search Org", slug="search-org")
    foreign_organization = Organization(name="Foreign Org", slug="foreign-org")
    user = User(email="search@example.test", display_name="Search Analyst", password_hash="hash")
    foreign_user = User(
        email="foreign@example.test", display_name="Foreign Analyst", password_hash="hash"
    )
    database.add_all([organization, foreign_organization, user, foreign_user])
    database.flush()

    for owner, creator, account_id, asset_name in (
        (organization, user, "123456789012", "production-records"),
        (foreign_organization, foreign_user, "210987654321", "production-secrets"),
    ):
        account = CloudAccount(
            organization_id=owner.id,
            created_by_user_id=creator.id,
            name="Production AWS",
            account_id=account_id,
            role_arn=f"arn:aws:iam::{account_id}:role/ReadOnly",
            external_id=f"external-{account_id}",
            primary_region="us-east-1",
            environment="Production",
            connection_status="connected",
            validation_mode="real",
        )
        database.add(account)
        database.flush()
        database.add(
            Asset(
                organization_id=owner.id,
                cloud_account_id=account.id,
                provider="AWS",
                resource_type="s3_bucket",
                resource_id=asset_name,
                region_code="us-east-1",
                name=asset_name,
            )
        )
    database.flush()

    claims = {
        "sub": str(user.id),
        "mid": str(uuid4()),
        "org": str(organization.id),
        "sid": str(uuid4()),
        "role": "SECURITY_ANALYST",
    }
    principal = Principal(claims, {"assets:read"})
    results = search(principal, database, q="production", entity_types="asset")
    assert results.total == 1
    assert results.results[0].title == "production-records"

    denied = Principal(claims, set())
    assert search(denied, database, q="production", entity_types="asset").total == 0
