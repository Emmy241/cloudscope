"""Findings, rule results and the rule pack (read-only; M4)."""

from __future__ import annotations

import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Query, status

from app.models import AnalysisRun
from app.schemas import FindingOut, FindingsPageOut, RulePackOut, RuleResultsOut
from app.security.deps import DbDep, WorkspaceReader
from app.services import findings, views

router = APIRouter(prefix="/workspaces/{workspace_id}", tags=["findings"])

Severity = Literal["info", "low", "medium", "high", "critical"]
Confidence = Literal["low", "medium", "high"]
Outcome = Literal["finding", "passed", "not_assessed", "error"]
RuleId = Annotated[str, Query(pattern=r"^CS-[A-Z][A-Z0-9]{1,3}-\d{3}$", max_length=16)]


def _run(db: DbDep, workspace_id: uuid.UUID, run_id: uuid.UUID) -> AnalysisRun:
    try:
        return views.get_run(db, workspace_id, run_id)
    except views.NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Run not found") from None


@router.get("/runs/{run_id}/findings", response_model=FindingsPageOut)
def list_findings(
    run_id: uuid.UUID,
    access: WorkspaceReader,
    db: DbDep,
    rule_id: RuleId | None = None,
    severity: Severity | None = None,
    confidence: Confidence | None = None,
    principal: Annotated[str | None, Query(max_length=200)] = None,
    sort: findings.SortKey = "severity",
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
) -> FindingsPageOut:
    return findings.list_findings(
        db,
        _run(db, access.workspace.id, run_id),
        rule_id=rule_id,
        severity=severity,
        confidence=confidence,
        principal=principal,
        sort=sort,
        limit=limit,
        offset=offset,
    )


@router.get("/runs/{run_id}/findings/{finding_id}", response_model=FindingOut)
def get_finding(
    run_id: uuid.UUID, finding_id: uuid.UUID, access: WorkspaceReader, db: DbDep
) -> FindingOut:
    run = _run(db, access.workspace.id, run_id)
    try:
        return findings.get_finding(db, run, finding_id)
    except views.NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found") from None


@router.get("/runs/{run_id}/rule-results", response_model=RuleResultsOut)
def list_rule_results(
    run_id: uuid.UUID,
    access: WorkspaceReader,
    db: DbDep,
    outcome: Outcome | None = None,
    rule_id: RuleId | None = None,
) -> RuleResultsOut:
    run = _run(db, access.workspace.id, run_id)
    return findings.rule_results(db, run, outcome=outcome, rule_id=rule_id)


@router.get("/rules", response_model=RulePackOut)
def get_rules(access: WorkspaceReader) -> RulePackOut:
    return findings.rule_pack()
