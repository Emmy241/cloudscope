"""Cloud accounts in fixture mode, uploaded bundles, preflight and account removal.

Identity always comes from the data source, never from the client: a fixture account's AWS
account ID, role ARN and regions are read from its (validated) bundle, and a preflight reports
what the source says, which a run then has to match (PLAN §1.5).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession

from app import audit
from app.collector.aws.api import AwsReadOnlyApi, SessionFactory, default_session_factory
from app.collector.aws.session import ALLOWED_REGIONS
from app.collector.base import CallFailedError
from app.collector.fixture.bundle import Bundle, BundleError, validate, validate_bytes
from app.models import (
    AnalysisRun,
    CloudAccount,
    CollectionCallRow,
    FixtureBundle,
    InventoryItem,
    PreflightCheck,
    Snapshot,
    User,
    Workspace,
)
from app.security import confirm_tokens
from app.services import scenarios

PREFLIGHT_TTL = timedelta(minutes=10)
REMOVE_ACCOUNT = "account.remove"


class NotFoundError(Exception):
    pass


class ConflictError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class ConfirmationError(Exception):
    pass


class TypedConfirmationError(Exception):
    pass


# --- bundles ------------------------------------------------------------------------------


def store_bundle(db: DbSession, *, actor: User, workspace: Workspace, raw: bytes) -> FixtureBundle:
    """Validate an uploaded bundle (raises BundleError) and keep it for fixture accounts."""
    bundle = validate_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()
    row = FixtureBundle(
        workspace_id=workspace.id,
        scenario=bundle.scenario,
        title=bundle.title,
        account_id=bundle.account_id,
        sha256=digest,
        size_bytes=len(raw),
        content=json.loads(raw),
        uploaded_by=actor.id,
    )
    db.add(row)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise ConflictError("This bundle has already been uploaded to this workspace.") from None
    audit.record(
        db,
        action="bundle.upload",
        actor_id=actor.id,
        workspace_id=workspace.id,
        resource_type="fixture_bundle",
        resource_id=row.id,
        details={"scenario": bundle.scenario, "size_bytes": len(raw), "sha256": digest},
    )
    db.commit()
    return row


def list_bundles(db: DbSession, workspace_id: uuid.UUID) -> list[FixtureBundle]:
    return list(
        db.scalars(
            select(FixtureBundle)
            .where(FixtureBundle.workspace_id == workspace_id)
            .order_by(FixtureBundle.created_at.desc())
        )
    )


def bundle_for(db: DbSession, account: CloudAccount) -> Bundle:
    """The validated bundle behind a fixture account (re-validated on every use)."""
    if account.scenario_key is not None:
        return scenarios.load(account.scenario_key)
    row = db.scalar(
        select(FixtureBundle).where(
            FixtureBundle.id == account.fixture_bundle_id,
            FixtureBundle.workspace_id == account.workspace_id,
        )
    )
    if row is None:
        raise BundleError("the uploaded bundle for this account is missing")
    return validate(row.content)


# --- accounts -----------------------------------------------------------------------------


def register_fixture_account(
    db: DbSession,
    *,
    actor: User,
    workspace: Workspace,
    label: str,
    scenario_key: str | None,
    fixture_bundle_id: uuid.UUID | None,
) -> CloudAccount:
    if (scenario_key is None) == (fixture_bundle_id is None):
        raise ConflictError("Choose exactly one of a built-in scenario or an uploaded bundle.")
    if scenario_key is not None:
        try:
            bundle = scenarios.load(scenario_key)
        except KeyError:
            raise NotFoundError from None
    else:
        row = db.scalar(
            select(FixtureBundle).where(
                FixtureBundle.id == fixture_bundle_id, FixtureBundle.workspace_id == workspace.id
            )
        )
        if row is None:
            raise NotFoundError
        bundle = validate(row.content)
    account = CloudAccount(
        workspace_id=workspace.id,
        label=label,
        mode="fixture",
        aws_account_id=bundle.account_id,
        scenario_key=scenario_key,
        fixture_bundle_id=fixture_bundle_id,
        role_arn=bundle.role_arn,
        regions=list(bundle.regions),
        created_by=actor.id,
    )
    db.add(account)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise ConflictError("An account with this label already exists.") from None
    audit.record(
        db,
        action="account.register",
        actor_id=actor.id,
        workspace_id=workspace.id,
        resource_type="cloud_account",
        resource_id=account.id,
        details={
            "mode": "fixture",
            "aws_account_id": account.aws_account_id,
            "source": scenario_key or "upload",
        },
    )
    db.commit()
    return account


def get_account(db: DbSession, workspace_id: uuid.UUID, account_id: uuid.UUID) -> CloudAccount:
    account = db.scalar(
        select(CloudAccount).where(
            CloudAccount.id == account_id, CloudAccount.workspace_id == workspace_id
        )
    )
    if account is None:
        raise NotFoundError
    return account


def list_accounts(db: DbSession, workspace_id: uuid.UUID) -> list[CloudAccount]:
    return list(
        db.scalars(
            select(CloudAccount)
            .where(CloudAccount.workspace_id == workspace_id)
            .order_by(CloudAccount.label)
        )
    )


def latest_preflight(db: DbSession, account_id: uuid.UUID) -> PreflightCheck | None:
    return db.scalar(
        select(PreflightCheck)
        .where(PreflightCheck.account_id == account_id)
        .order_by(PreflightCheck.checked_at.desc())
        .limit(1)
    )


def preflight(
    db: DbSession,
    *,
    actor: User,
    account: CloudAccount,
    secret_key: str = "",
    aws_enabled: bool = False,
    now: datetime | None = None,
) -> PreflightCheck:
    """Resolve the identity CloudScope would act as, before any collection: the bundle's
    synthetic identity in fixture mode, AssumeRole + GetCallerIdentity in AWS mode."""
    now = now or datetime.now(UTC)
    check = PreflightCheck(
        account_id=account.id,
        status="failed",
        regions=list(account.regions),
        synthetic=account.mode == "fixture",
        checked_by=actor.id,
        checked_at=now,
        expires_at=now,
    )
    if account.mode == "fixture":
        try:
            bundle = bundle_for(db, account)
            check.status = "ok" if bundle.account_id == account.aws_account_id else "mismatch"
            check.caller_account_id = bundle.account_id
            check.caller_arn = bundle.role_arn
            check.alias = bundle.alias
            check.regions = list(bundle.regions)
            check.expires_at = now + PREFLIGHT_TTL
        except BundleError:
            check.error_code = "BundleInvalid"
    elif not aws_enabled:
        check.error_code = "AwsModeDisabled"
    else:
        try:
            identity = aws_api_for(account, secret_key, "cloudscope-preflight").identity()
            check.status = "ok" if identity.account_id == account.aws_account_id else "mismatch"
            check.caller_account_id = identity.account_id
            check.caller_arn = identity.role_arn
            check.alias = identity.alias
            check.expires_at = now + PREFLIGHT_TTL
        except CallFailedError as exc:
            check.error_code = exc.code
    db.add(check)
    audit.record(
        db,
        action="account.preflight",
        actor_id=actor.id,
        workspace_id=account.workspace_id,
        resource_type="cloud_account",
        resource_id=account.id,
        details={
            "status": check.status,
            "caller_account_id": check.caller_account_id,
            "error_code": check.error_code,
        },
    )
    db.commit()
    return check


# --- AWS mode (ADR-005) --------------------------------------------------------------------

ROLE_ARN = re.compile(r"^arn:aws:iam::(\d{12}):role/[\w+=,.@/-]{1,512}$")


class AwsModeDisabledError(Exception):
    pass


class InvalidAwsAccountError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def external_id_for(secret_key: str, account_id: uuid.UUID) -> str:
    """The ExternalId for an account's trust policy. Derived, never stored: AssumeRole needs
    the full value on every run, so it is recomputed from the server secret (ADR-005)."""
    mac = hmac.new(secret_key.encode(), b"external-id:" + str(account_id).encode(), "sha256")
    return "cloudscope-" + mac.hexdigest()[:48]


def trust_policy_for(source_account: str, external_id: str) -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{source_account}:root"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"sts:ExternalId": external_id}},
            }
        ],
    }


# Indirection so tests can substitute a Stubber-backed session factory.
AWS_SESSION_FACTORY: SessionFactory = default_session_factory


def aws_api_for(account: CloudAccount, secret_key: str, session_name: str) -> AwsReadOnlyApi:
    if account.role_arn is None:
        raise CallFailedError("RoleArnMissing")
    return AwsReadOnlyApi(
        role_arn=account.role_arn,
        external_id=external_id_for(secret_key, account.id),
        regions=tuple(account.regions),
        session_name=session_name,
        session_factory=AWS_SESSION_FACTORY,
    )


def register_aws_account(
    db: DbSession,
    *,
    actor: User,
    workspace: Workspace,
    label: str,
    role_arn: str,
    regions: list[str],
    aws_enabled: bool,
    allowed_account_ids: frozenset[str],
    secret_key: str,
) -> tuple[CloudAccount, str]:
    """Returns the account and its ExternalId (shown to the user once, for the trust policy)."""
    if not aws_enabled:
        raise AwsModeDisabledError
    match = ROLE_ARN.fullmatch(role_arn)
    if match is None:
        raise InvalidAwsAccountError(
            "Role ARN must look like arn:aws:iam::<12 digits>:role/<name>."
        )
    aws_account_id = match.group(1)
    if aws_account_id not in allowed_account_ids:
        raise InvalidAwsAccountError(
            "This AWS account is not on the operator's allowlist "
            "(CLOUDSCOPE_ALLOWED_AWS_ACCOUNT_IDS)."
        )
    if not 1 <= len(regions) <= 4 or len(set(regions)) != len(regions):
        raise InvalidAwsAccountError("Choose between one and four distinct regions.")
    if any(r not in ALLOWED_REGIONS for r in regions):
        raise InvalidAwsAccountError("A region is not on the supported list.")
    account_id = uuid.uuid4()
    external_id = external_id_for(secret_key, account_id)
    account = CloudAccount(
        id=account_id,
        workspace_id=workspace.id,
        label=label,
        mode="aws",
        aws_account_id=aws_account_id,
        role_arn=role_arn,
        regions=regions,
        external_id_last4=external_id[-4:],
        created_by=actor.id,
    )
    db.add(account)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise ConflictError("An account with this label already exists.") from None
    audit.record(
        db,
        action="account.register",
        actor_id=actor.id,
        workspace_id=workspace.id,
        resource_type="cloud_account",
        resource_id=account.id,
        details={"mode": "aws", "aws_account_id": aws_account_id, "regions": regions},
    )
    db.commit()
    return account, external_id


# --- removal (ADR-009) ---------------------------------------------------------------------


def _removal_impact(db: DbSession, account: CloudAccount) -> dict[str, object]:
    runs = select(AnalysisRun.id).where(AnalysisRun.account_id == account.id)
    snapshots = select(Snapshot.id).where(Snapshot.run_id.in_(runs))

    def count(stmt: Any) -> int:
        return int(db.scalar(select(func.count()).select_from(stmt.subquery())) or 0)

    return {
        "account": str(account.id),
        "label": account.label,
        "aws_account_id": account.aws_account_id,
        "analysis_runs": count(runs),
        "snapshots": count(snapshots),
        "inventory_items": count(
            select(InventoryItem.id).where(InventoryItem.snapshot_id.in_(snapshots))
        ),
        "collection_calls": count(
            select(CollectionCallRow.id).where(CollectionCallRow.run_id.in_(runs))
        ),
        "preflight_checks": count(
            select(PreflightCheck.id).where(PreflightCheck.account_id == account.id)
        ),
        "audit_events_kept": True,
    }


def preview_account_removal(
    db: DbSession, *, secret_key: str, actor: User, account: CloudAccount
) -> tuple[dict[str, object], str, datetime]:
    impact = _removal_impact(db, account)
    token, expires_at = confirm_tokens.issue(
        secret_key,
        user=str(actor.id),
        action=REMOVE_ACCOUNT,
        resource=str(account.id),
        impact=impact,
    )
    audit.record(
        db,
        action="account.delete_previewed",
        actor_id=actor.id,
        workspace_id=account.workspace_id,
        resource_type="cloud_account",
        resource_id=account.id,
        details=_counts_only(impact),
    )
    db.commit()
    return impact, token, expires_at


def remove_account(
    db: DbSession,
    *,
    secret_key: str,
    actor: User,
    account: CloudAccount,
    confirm_token: str,
    confirm: str,
) -> dict[str, object]:
    impact = _removal_impact(db, account)
    if not confirm_tokens.verify(
        confirm_token,
        secret_key,
        user=str(actor.id),
        action=REMOVE_ACCOUNT,
        resource=str(account.id),
        impact=impact,
    ):
        db.rollback()
        raise ConfirmationError
    if confirm.strip() != account.aws_account_id:
        db.rollback()
        raise TypedConfirmationError
    workspace_id, account_id = account.workspace_id, account.id
    db.delete(account)  # cascades to preflights, runs, calls, snapshots and inventory
    audit.record(
        db,
        action=REMOVE_ACCOUNT,
        actor_id=actor.id,
        workspace_id=workspace_id,
        resource_type="cloud_account",
        resource_id=account_id,
        details=_counts_only(impact),
    )
    db.commit()
    return impact


def _counts_only(impact: dict[str, object]) -> dict[str, int]:
    return {k: v for k, v in impact.items() if isinstance(v, int) and not isinstance(v, bool)}
