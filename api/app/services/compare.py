"""Load stored runs into comparison data, always scoped to one workspace."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app.domain.compare import RunData, compare
from app.models import (
    AnalysisRun,
    AttackPathRow,
    Finding,
    GraphNode,
    InventoryItem,
    RuleResultRow,
    Snapshot,
)
from app.services.views import NotFoundError, get_run


class NotComparableError(Exception):
    """The two runs cannot be compared (same run, not analysed, or different accounts)."""


def load(db: DbSession, run: AnalysisRun) -> RunData:
    snapshot = db.scalar(select(Snapshot).where(Snapshot.run_id == run.id))
    data = RunData(
        run_id=str(run.id),
        number=run.number,
        mode=run.mode,
        rule_pack_version=run.rule_pack_version,
        rule_pack_hash=run.rule_pack_hash,
        regions=list(run.scope.get("regions") or []),
        aws_account_id=str(run.scope.get("aws_account_id") or ""),
        source=str(run.scope.get("source") or ""),
        collected_at=snapshot.collected_at.isoformat() if snapshot else None,
    )
    subjects: dict[uuid.UUID, str] = {}
    for row in db.scalars(select(RuleResultRow).where(RuleResultRow.run_id == run.id)):
        data.results[(row.rule_id, row.subject_key)] = (row.outcome, row.reason)
        if row.finding_id is not None:
            subjects[row.finding_id] = row.subject_key
    for f in db.scalars(select(Finding).where(Finding.run_id == run.id)):
        data.findings[f.fingerprint] = {
            "rule_id": f.rule_id,
            "severity": f.severity,
            "confidence": f.confidence,
            "title": f.title,
            "principal_arn": f.principal_arn,
            "resource_arn": f.resource_arn,
            "subject": subjects.get(f.id, "account"),
        }
    if snapshot is not None:
        for item in db.scalars(
            select(InventoryItem).where(InventoryItem.snapshot_id == snapshot.id)
        ):
            data.items[(item.kind, item.natural_key)] = {
                "name": item.name,
                "arn": item.arn,
                "attributes": item.attributes,
            }
    labels = {
        n.key: n.label for n in db.scalars(select(GraphNode).where(GraphNode.run_id == run.id))
    }
    for p in db.scalars(select(AttackPathRow).where(AttackPathRow.run_id == run.id)):
        data.paths[p.fingerprint] = {
            "entry": labels.get(p.entry_node, p.entry_node),
            "target": labels.get(p.target_node, p.target_node),
            "length": p.length,
            "confidence": p.confidence,
            "summary": " → ".join(
                [labels.get(p.entry_node, p.entry_node)]
                + [f"{s['kind']} → {labels.get(s['target'], s['target'])}" for s in p.steps_json]
            ),
        }
    return data


def compare_runs(
    db: DbSession, workspace_id: uuid.UUID, base_id: uuid.UUID, current: AnalysisRun
) -> dict[str, Any]:
    try:
        base = get_run(db, workspace_id, base_id)
    except NotFoundError:
        raise
    if base.id == current.id:
        raise NotComparableError("Choose two different runs.")
    if base.rule_pack_version is None or current.rule_pack_version is None:
        raise NotComparableError("Both runs must have been analysed.")
    if base.scope.get("aws_account_id") != current.scope.get("aws_account_id"):
        raise NotComparableError("Runs of different AWS accounts cannot be compared.")
    return compare(load(db, base), load(db, current))
