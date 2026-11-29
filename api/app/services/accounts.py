"""Cloud accounts in fixture mode, uploaded bundles, preflight and account removal.

Identity always comes from the data source, never from the client: a fixture account's AWS
account ID, role ARN and regions are read from its (validated) bundle, and a preflight reports
what the source says, which a run then has to match (PLAN §1.5).
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession

from app import audit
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
    db: DbSession, *, actor: User, account: CloudAccount, now: datetime | None = None
) -> PreflightCheck:
    """Resolve the identity CloudScope would act as, before any collection. In fixture mode
    the identity is the bundle's synthetic one."""
    now = now or datetime.now(UTC)
    try:
        bundle = bundle_for(db, account)
        status = "ok" if bundle.account_id == account.aws_account_id else "mismatch"
        check = PreflightCheck(
            account_id=account.id,
            status=status,
            caller_account_id=bundle.account_id,
            caller_arn=bundle.role_arn,
            alias=bundle.alias,
            regions=list(bundle.regions),
            synthetic=True,
            checked_by=actor.id,
            checked_at=now,
            expires_at=now + PREFLIGHT_TTL,
        )
    except BundleError:
        check = PreflightCheck(
            account_id=account.id,
            status="failed",
            regions=[],
            synthetic=True,
            checked_by=actor.id,
            checked_at=now,
            expires_at=now,
        )
    db.add(check)
    audit.record(
        db,
        action="account.preflight",
        actor_id=actor.id,
        workspace_id=account.workspace_id,
        resource_type="cloud_account",
        resource_id=account.id,
        details={"status": check.status, "caller_account_id": check.caller_account_id},
    )
    db.commit()
    return check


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
