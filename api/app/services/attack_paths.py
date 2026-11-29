"""Attack paths of a run (read-only), always reached through a run the caller's workspace
owns."""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app.models import AnalysisRun, AttackPathRow, GraphEdge, GraphNode
from app.schemas import (
    AttackPathOut,
    AttackPathsPageOut,
    AttackPathStepOut,
    AttackPathSummaryOut,
    GraphEdgeOut,
    GraphNodeOut,
)
from app.services.views import NotFoundError


def _nodes(db: DbSession, run: AnalysisRun, keys: set[str]) -> dict[str, GraphNodeOut]:
    rows = db.scalars(select(GraphNode).where(GraphNode.run_id == run.id, GraphNode.key.in_(keys)))
    found = {r.key: GraphNodeOut.model_validate(r) for r in rows}
    return {k: found.get(k, GraphNodeOut(key=k, kind="unknown", label=k)) for k in keys}


def _summary(row: AttackPathRow, nodes: dict[str, GraphNodeOut]) -> AttackPathSummaryOut:
    return AttackPathSummaryOut(
        id=row.id,
        entry=nodes[row.entry_node],
        target=nodes[row.target_node],
        entry_basis=row.entry_basis,
        length=row.length,
        confidence=row.confidence,
        fingerprint=row.fingerprint,
    )


def list_paths(db: DbSession, run: AnalysisRun) -> AttackPathsPageOut:
    rows = list(
        db.scalars(
            select(AttackPathRow)
            .where(AttackPathRow.run_id == run.id)
            .order_by(AttackPathRow.position)
        )
    )
    nodes = _nodes(db, run, {k for r in rows for k in (r.entry_node, r.target_node)})
    return AttackPathsPageOut(items=[_summary(r, nodes) for r in rows], search=run.path_search)


def get_path(db: DbSession, run: AnalysisRun, path_id: uuid.UUID) -> AttackPathOut:
    row = db.scalar(
        select(AttackPathRow).where(AttackPathRow.run_id == run.id, AttackPathRow.id == path_id)
    )
    if row is None:
        raise NotFoundError
    edge_keys = [str(step["edge"]) for step in row.steps_json]
    edges = {
        e.edge_key: GraphEdgeOut.model_validate(e)
        for e in db.scalars(
            select(GraphEdge).where(GraphEdge.run_id == run.id, GraphEdge.edge_key.in_(edge_keys))
        )
    }
    node_keys = {row.entry_node, row.target_node}
    for edge in edges.values():
        node_keys |= {edge.source, edge.target}
    nodes = _nodes(db, run, node_keys)
    steps = [
        AttackPathStepOut(
            index=int(step["index"]), text=str(step["text"]), edge=edges[str(step["edge"])]
        )
        for step in row.steps_json
        if str(step["edge"]) in edges
    ]
    ordered = [row.entry_node, *(s.edge.target for s in steps)]
    return AttackPathOut(
        **_summary(row, nodes).model_dump(),
        steps=steps,
        nodes=[nodes[k] for k in dict.fromkeys(ordered)],
    )
