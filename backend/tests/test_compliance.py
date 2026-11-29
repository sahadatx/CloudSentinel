"""Compliance aggregation semantics for latest per-resource assessments."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

from app.compliance.service import control_status
from app.core.models import ComplianceControl


class _Rows:
    def __init__(self, rows: list[tuple[object, str, datetime]]) -> None:
        self._rows = rows

    def all(self) -> list[tuple[object, str, datetime]]:
        return self._rows


class _Session:
    def __init__(self, rows: list[tuple[object, str, datetime]]) -> None:
        self.rows = rows

    def execute(self, _statement: object) -> _Rows:
        return _Rows(self.rows)


def test_control_status_uses_latest_result_per_asset_and_returns_partial() -> None:
    asset_a, asset_b = uuid4(), uuid4()
    now = datetime.now(UTC)
    session = _Session(
        [
            (asset_a, "PASS", now),
            (asset_a, "FAIL", now - timedelta(minutes=1)),
            (asset_b, "FAIL", now - timedelta(seconds=1)),
        ]
    )
    control = ComplianceControl(id=uuid4())

    assert control_status(session, uuid4(), control) == ("PARTIAL", 2, 1, 1, 0, 0, 0)  # type: ignore[arg-type]


def test_control_status_is_not_assessed_without_tenant_assessments() -> None:
    control = ComplianceControl(id=uuid4())

    assert control_status(_Session([]), uuid4(), control) == ("NOT_ASSESSED", 0, 0, 0, 0, 0, 0)  # type: ignore[arg-type]


def test_not_applicable_control_has_no_compliance_score() -> None:
    control = ComplianceControl(id=uuid4())
    rows = [(uuid4(), "NOT_APPLICABLE", datetime.now(UTC))]

    assert control_status(_Session(rows), uuid4(), control) == ("NOT_APPLICABLE", 0, 0, 0, 0, 0, 1)  # type: ignore[arg-type]
