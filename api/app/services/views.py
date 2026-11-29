"""Read models shared by routers: runs and inventory, always re-scoped by workspace."""

from __future__ import annotations

import uuid

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session as DbSession

from app.models import (
    AnalysisRun,
    CloudAccount,
    CollectionCallRow,
    Finding,
    InventoryItem,
    Snapshot,
)
from app.schemas import CallOut, InventoryItemOut, InventoryPageOut, RunDetailOut, RunOut


class NotFoundError(Exception):
    pass


def severity_counts(db: DbSession, run_id: uuid.UUID) -> dict[str, int]:
    rows = db.execute(
        select(Finding.severity, func.count())
        .where(Finding.run_id == run_id)
        .group_by(Finding.severity)
    )
    return {str(severity): int(n) for severity, n in rows}


def run_out(db: DbSession, run: AnalysisRun) -> RunOut:
    label = db.scalar(select(CloudAccount.label).where(CloudAccount.id == run.account_id)) or ""
    snapshot = db.scalar(select(Snapshot).where(Snapshot.run_id == run.id))
    return RunOut(
        id=run.id,
        account_id=run.account_id,
        account_label=label,
        number=run.number,
        status=run.status,
        mode=run.mode,
        scope=run.scope,
        requested_at=run.requested_at,
        started_at=run.started_at,
        finished_at=run.finished_at,
        collector_version=run.collector_version,
        coverage=run.coverage,
        failure_reason=run.failure_reason,
        inventory_counts=snapshot.counts if snapshot else None,
        collected_at=snapshot.collected_at if snapshot else None,
        rule_pack_version=run.rule_pack_version,
        rule_pack_hash=run.rule_pack_hash,
        path_search=run.path_search,
        findings_by_severity=(severity_counts(db, run.id) if run.rule_pack_version else None),
    )


def get_run(db: DbSession, workspace_id: uuid.UUID, run_id: uuid.UUID) -> AnalysisRun:
    run = db.scalar(
        select(AnalysisRun).where(
            AnalysisRun.id == run_id, AnalysisRun.workspace_id == workspace_id
        )
    )
    if run is None:
        raise NotFoundError
    return run


def list_runs(
    db: DbSession, workspace_id: uuid.UUID, account_id: uuid.UUID | None, limit: int
) -> list[RunOut]:
    stmt = select(AnalysisRun).where(AnalysisRun.workspace_id == workspace_id)
    if account_id is not None:
        stmt = stmt.where(AnalysisRun.account_id == account_id)
    runs = db.scalars(stmt.order_by(AnalysisRun.requested_at.desc()).limit(limit))
    return [run_out(db, r) for r in runs]


def run_detail(db: DbSession, run: AnalysisRun) -> RunDetailOut:
    calls = db.scalars(
        select(CollectionCallRow)
        .where(CollectionCallRow.run_id == run.id)
        .order_by(CollectionCallRow.position)
    )
    return RunDetailOut(
        **run_out(db, run).model_dump(), calls=[CallOut.model_validate(c) for c in calls]
    )


def inventory(
    db: DbSession,
    run: AnalysisRun,
    *,
    kind: str | None,
    query: str | None,
    limit: int,
    offset: int,
) -> InventoryPageOut:
    snapshot = db.scalar(select(Snapshot).where(Snapshot.run_id == run.id))
    if snapshot is None:
        return InventoryPageOut(items=[], total=0, counts={})
    stmt = select(InventoryItem).where(InventoryItem.snapshot_id == snapshot.id)
    if kind:
        stmt = stmt.where(InventoryItem.kind == kind)
    if query:
        pattern = "%" + query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        stmt = stmt.where(
            or_(
                InventoryItem.name.ilike(pattern, escape="\\"),
                InventoryItem.arn.ilike(pattern, escape="\\"),
            )
        )
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(
        stmt.order_by(InventoryItem.kind, InventoryItem.name).limit(limit).offset(offset)
    )
    return InventoryPageOut(
        items=[InventoryItemOut.model_validate(r) for r in rows],
        total=int(total),
        counts=snapshot.counts,
    )


def inventory_item(db: DbSession, run: AnalysisRun, item_id: uuid.UUID) -> InventoryItemOut:
    row = db.scalar(
        select(InventoryItem)
        .join(Snapshot, Snapshot.id == InventoryItem.snapshot_id)
        .where(Snapshot.run_id == run.id, InventoryItem.id == item_id)
    )
    if row is None:
        raise NotFoundError
    return InventoryItemOut.model_validate(row)
