"""Report request validation, immutable snapshot shape, and safe artifact rendering."""

from collections.abc import Iterator
from datetime import date
from uuid import uuid4

import pytest
from pydantic import ValidationError
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.core.database import Base, create_session_factory
from app.core.models import Organization
from app.operations.router import _build_report_snapshot, _report_csv, _report_pdf
from app.operations.schemas import ReportCreate, ReportFilters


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


def test_report_request_validates_scope_and_date_order() -> None:
    request = ReportCreate(
        name="Production findings",
        report_type="findings",
        file_format="CSV",
        filters={"severities": ["CRITICAL"], "date_from": "2026-10-01"},
    )
    assert request.filters.date_from == date(2026, 10, 1)
    with pytest.raises(ValidationError, match="date_from must be on or before date_to"):
        ReportFilters(date_from=date(2026, 10, 8), date_to=date(2026, 10, 1))
    with pytest.raises(ValidationError):
        ReportCreate(name="x", report_type="unknown")


def test_snapshot_is_tenant_scoped_and_versioned(database: Session) -> None:
    organization = Organization(name="Reports Org", slug="reports-org")
    database.add(organization)
    database.flush()

    account_id = uuid4()
    snapshot = _build_report_snapshot(
        database,
        organization.id,
        "assets",
        filters={"environment": "Production", "cloud_account_id": str(account_id)},
        report_name="Production assets",
    )

    assert snapshot["items"] == []
    metadata = snapshot["metadata"]
    assert isinstance(metadata, dict)
    assert metadata == {
        "report_name": "Production assets",
        "report_type": "assets",
        "organization_id": str(organization.id),
        "filters": {"environment": "Production", "cloud_account_id": str(account_id)},
        "generator_version": "1.0",
        "data_snapshot_at": metadata["data_snapshot_at"],
    }


def test_exports_are_valid_pdf_and_spreadsheet_safe_csv() -> None:
    snapshot = {
        "generated_at": "2026-10-08T00:00:00+00:00",
        "items": [{"finding_id": '=HYPERLINK("x")', "severity": "HIGH"}],
    }
    pdf = _report_pdf(snapshot, "Findings report")
    csv_content = _report_csv(snapshot)

    assert pdf.startswith(b"%PDF-1.4")
    assert pdf.rstrip().endswith(b"%%EOF")
    assert "'=HYPERLINK" in csv_content
