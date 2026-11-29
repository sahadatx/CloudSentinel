"""Tenant-scoped asset inventory, lifecycle, and export behavior."""

from collections.abc import Iterator
from types import SimpleNamespace
from typing import cast
from uuid import uuid4

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.assets.router import (
    asset_filter_options,
    asset_summary,
    export_assets,
    get_asset,
    list_assets,
)
from app.auth.dependencies import Principal
from app.core.database import Base, create_session_factory
from app.core.domain_errors import NotFoundError
from app.core.models import Asset, CloudAccount, Organization, ScanJob, User
from app.scan_jobs.tasks import _mark_unseen_assets

AssetInventory = tuple[Organization, CloudAccount, Asset, Principal, Principal, Asset]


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
def inventory(database: Session) -> AssetInventory:
    organization = Organization(name="Asset Org", slug="asset-org")
    other_organization = Organization(name="Other Org", slug="other-org")
    user = User(email="asset@example.test", display_name="Asset Analyst", password_hash="hash")
    other_user = User(
        email="other-asset@example.test", display_name="Other Analyst", password_hash="hash"
    )
    database.add_all([organization, other_organization, user, other_user])
    database.flush()
    account = CloudAccount(
        organization_id=organization.id,
        created_by_user_id=user.id,
        name="Production AWS",
        account_id="123456789012",
        role_arn="arn:aws:iam::123456789012:role/CloudSentinelReadOnly",
        external_id="external-id",
        primary_region="us-east-1",
        environment="Production",
        connection_status="connected",
        validation_mode="real",
    )
    foreign_account = CloudAccount(
        organization_id=other_organization.id,
        created_by_user_id=other_user.id,
        name="Foreign AWS",
        account_id="210987654321",
        role_arn="arn:aws:iam::210987654321:role/CloudSentinelReadOnly",
        external_id="foreign-external-id",
        primary_region="us-east-1",
        connection_status="connected",
        validation_mode="real",
    )
    database.add_all([account, foreign_account])
    database.flush()
    asset = Asset(
        organization_id=organization.id,
        cloud_account_id=account.id,
        provider="AWS",
        resource_type="s3_bucket",
        resource_id="production-data",
        resource_arn="arn:aws:s3:::production-data",
        region_code="us-east-1",
        name="Production Data",
        tags={"Environment": "production"},
        attributes={"versioning": "Enabled"},
    )
    foreign_asset = Asset(
        organization_id=other_organization.id,
        cloud_account_id=foreign_account.id,
        provider="AWS",
        resource_type="s3_bucket",
        resource_id="foreign-data",
        region_code="us-east-1",
        name="Foreign Data",
    )
    database.add_all([asset, foreign_asset])
    database.commit()
    principal = Principal(
        {
            "sub": str(user.id),
            "mid": str(uuid4()),
            "org": str(organization.id),
            "sid": str(uuid4()),
            "role": "SECURITY_ANALYST",
        },
        {"assets:read", "findings:read"},
    )
    foreign_principal = Principal(
        {
            "sub": str(other_user.id),
            "mid": str(uuid4()),
            "org": str(other_organization.id),
            "sid": str(uuid4()),
            "role": "SECURITY_ANALYST",
        },
        {"assets:read"},
    )
    return organization, account, asset, principal, foreign_principal, foreign_asset


def test_asset_list_filters_and_includes_account_context(
    database: Session, inventory: AssetInventory
) -> None:
    _org, account, asset, principal, _foreign, _foreign_asset = inventory
    page = list_assets(
        principal,
        database,
        offset=0,
        limit=50,
        cloud_account_id=account.id,
        environment="Production",
        status="active",
        search="production-data",
    )
    assert page.total == 1
    assert page.items[0].id == asset.id
    assert page.items[0].cloud_account_name == "Production AWS"
    assert page.items[0].environment == "Production"
    assert page.items[0].status == "active"


def test_asset_details_are_tenant_scoped(database: Session, inventory: AssetInventory) -> None:
    _org, _account, asset, principal, foreign_principal, foreign_asset = inventory
    assert get_asset(asset.id, principal, database).id == asset.id
    with pytest.raises(NotFoundError):
        get_asset(foreign_asset.id, principal, database)
    assert get_asset(foreign_asset.id, foreign_principal, database).id == foreign_asset.id


def test_asset_summary_and_filter_options_are_data_backed(
    database: Session, inventory: AssetInventory
) -> None:
    organization, account, asset, principal, _foreign, _foreign_asset = inventory
    summary = asset_summary(principal, database)
    options = asset_filter_options(principal, database)
    assert summary.total == 1
    assert summary.active == 1
    assert summary.stale == summary.removed == 0
    assert {item["id"] for item in options.accounts} == {str(account.id)}
    assert options.environments == ["Production"]
    assert options.resource_types == [asset.resource_type]
    assert database.get(Organization, organization.id) is not None


def test_asset_csv_export_is_tenant_scoped_and_formula_safe(
    database: Session, inventory: AssetInventory
) -> None:
    _org, _account, asset, principal, _foreign, foreign_asset = inventory
    asset.name = '=HYPERLINK("https://example.invalid")'
    database.commit()
    response = export_assets(principal, database)
    body = bytes(response.body).decode()
    assert response.media_type == "text/csv"
    assert "foreign-data" not in body
    assert "'=HYPERLINK" in body
    assert str(foreign_asset.id) not in body


def test_asset_becomes_removed_only_after_two_clean_misses(
    database: Session, inventory: AssetInventory
) -> None:
    organization, account, asset, _principal, _foreign, _foreign_asset = inventory
    scan = cast(
        ScanJob,
        SimpleNamespace(
            id=uuid4(),
            organization_id=organization.id,
            requested_regions=["us-east-1"],
            requested_resource_types=["s3_bucket"],
        ),
    )
    _mark_unseen_assets(database, scan, account)
    assert asset.status == "stale"
    assert asset.missed_scan_count == 1
    _mark_unseen_assets(database, scan, account)
    assert asset.status == "removed"
    assert asset.missed_scan_count == 2
