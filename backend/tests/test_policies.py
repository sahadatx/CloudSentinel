"""Tenant policy registry and safe rule validation coverage."""

from collections.abc import Iterator

import pytest
from pydantic import ValidationError
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.core.database import Base, create_session_factory
from app.core.models import (
    Asset,
    AuditEvent,
    CloudAccount,
    Finding,
    Membership,
    Organization,
    PolicyAssessment,
    PolicyAssessmentEvidence,
    PolicyDefinition,
    PolicyVersion,
    Role,
    ScanJob,
    User,
)
from app.policies.schemas import PolicyCreate, PolicyUpdate
from app.policies.service import (
    create_policy,
    ensure_builtin_policies,
    record_asset_assessments,
    update_policy,
)
from cloudsentinel_policy.engine import RuleDefinition, evaluate_rule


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


def _policy_payload(**overrides: object) -> PolicyCreate:
    payload: dict[str, object] = {
        "rule_id": "CUSTOM-TEST-001",
        "name": "S3 bucket encryption",
        "description": "Require encryption for S3 buckets.",
        "resource_types": ["s3_bucket"],
        "category": "STORAGE",
        "severity": "HIGH",
        "detection_logic": {"path": "attributes.encryption", "op": "equals", "value": "disabled"},
        "remediation": "Enable bucket encryption.",
    }
    payload.update(overrides)
    return PolicyCreate(**payload)


def test_registry_seeds_bundled_policies_per_organization(database: Session) -> None:
    organization = Organization(name="Policy Org", slug="policy-org")
    other = Organization(name="Other Policy Org", slug="other-policy-org")
    database.add_all([organization, other])
    database.commit()

    policies = ensure_builtin_policies(database, organization.id)
    other_policies = ensure_builtin_policies(database, other.id)

    assert policies
    assert all(
        policy.organization_id == organization.id and policy.is_builtin for policy in policies
    )
    assert all(policy.organization_id == other.id for policy in other_policies)
    assert (
        database.scalar(
            select(PolicyVersion.id).where(PolicyVersion.organization_id == organization.id)
        )
        is not None
    )


def test_policy_update_versions_definition_and_audits(database: Session) -> None:
    organization = Organization(name="Policy Org", slug="policy-org")
    user = User(email="policy@example.test", display_name="Policy Admin", password_hash="hash")
    database.add_all([organization, user])
    database.commit()

    policy = create_policy(
        database,
        organization_id=organization.id,
        actor_user_id=user.id,
        payload=_policy_payload(),
    )
    updated = update_policy(
        database,
        organization_id=organization.id,
        actor_user_id=user.id,
        policy_id=policy.id,
        payload=PolicyUpdate(severity="CRITICAL"),
    )

    versions = list(
        database.scalars(
            select(PolicyVersion)
            .where(
                PolicyVersion.organization_id == organization.id,
                PolicyVersion.policy_id == policy.id,
            )
            .order_by(PolicyVersion.version)
        ).all()
    )
    audit_actions = set(
        database.scalars(
            select(AuditEvent.action).where(AuditEvent.organization_id == organization.id)
        ).all()
    )
    assert updated.version == 2
    assert [version.version for version in versions] == [1, 2]
    assert versions[0].snapshot["severity"] == "HIGH"
    assert versions[1].snapshot["severity"] == "CRITICAL"
    assert audit_actions == {"POLICY_CREATED", "POLICY_UPDATED"}


def test_policy_schema_rejects_unsupported_assets_and_executable_logic() -> None:
    with pytest.raises(ValidationError):
        _policy_payload(resource_types=["unknown_resource"])
    policy = PolicyDefinition(
        rule_id="CUSTOM-TEST-001",
        name="Unsafe rule",
        description="Must not run code.",
        provider="AWS",
        resource_types=["s3_bucket"],
        category="STORAGE",
        severity="HIGH",
        status="enabled",
        version=1,
        detection_logic={"expression": "__import__('os').system('id')"},
        evidence_logic={},
        remediation="Do not execute rules.",
        compliance_controls=[],
    )
    with pytest.raises(Exception, match="Policy definition is invalid"):
        from app.policies.service import validate_policy_definition

        validate_policy_definition(policy)


def test_safe_rule_evaluation_returns_observed_value_and_non_applicable() -> None:
    rule = RuleDefinition(
        id="CUSTOM-TEST-001",
        name="Check S3 encryption",
        description="Require encryption.",
        version="1",
        severity="HIGH",
        category="STORAGE",
        resource_types=("s3_bucket",),
        condition={"path": "attributes.encryption", "op": "equals", "value": "disabled"},
        remediation="Enable encryption.",
    )
    evaluation = evaluate_rule(
        rule, {"resource_type": "s3_bucket", "attributes": {"encryption": "enabled"}}
    )

    assert evaluation is not None and evaluation.matched is False
    assert evaluation.observed == {"attributes.encryption": "enabled"}
    assert evaluate_rule(rule, {"resource_type": "ec2_instance"}) is None


def test_scan_assessment_persists_evidence_without_creating_findings(database: Session) -> None:
    organization = Organization(name="Policy Org", slug="policy-org")
    user = User(email="policy@example.test", display_name="Policy Admin", password_hash="hash")
    role = Role(code="ORG_ADMIN", description="Organization administrator")
    database.add_all([organization, user, role])
    database.flush()
    membership = Membership(organization_id=organization.id, user_id=user.id, role_id=role.id)
    account = CloudAccount(
        organization_id=organization.id,
        created_by_user_id=user.id,
        name="Production AWS",
        account_id="123456789012",
        external_id="external-id-for-tests",
        primary_region="us-east-1",
        connection_status="connected",
    )
    database.add_all([membership, account])
    database.flush()
    job = ScanJob(
        organization_id=organization.id,
        cloud_account_id=account.id,
        requested_by_user_id=user.id,
        requested_by_membership_id=membership.id,
        requested_regions=["us-east-1"],
        requested_resource_types=["s3_bucket"],
    )
    asset = Asset(
        organization_id=organization.id,
        cloud_account_id=account.id,
        provider="AWS",
        resource_type="s3_bucket",
        resource_id="unencrypted-data",
        region_code="us-east-1",
        attributes={"encryption": "disabled"},
    )
    database.add_all([job, asset])
    database.commit()
    policy = create_policy(
        database,
        organization_id=organization.id,
        actor_user_id=user.id,
        payload=_policy_payload(),
    )

    record_asset_assessments(database, job=job, asset=asset, policies=[policy])
    database.commit()

    assessment = database.scalar(
        select(PolicyAssessment).where(
            PolicyAssessment.organization_id == organization.id,
            PolicyAssessment.policy_id == policy.id,
            PolicyAssessment.asset_id == asset.id,
        )
    )
    assert assessment is not None and assessment.result == "FAIL"
    evidence = database.scalar(
        select(PolicyAssessmentEvidence).where(
            PolicyAssessmentEvidence.organization_id == organization.id,
            PolicyAssessmentEvidence.assessment_id == assessment.id,
        )
    )
    assert evidence is not None
    assert evidence.observed_state == {"attributes.encryption": "disabled"}
    assert (
        database.scalar(select(Finding.id).where(Finding.organization_id == organization.id))
        is None
    )
