"""Findings and rule results of a run (read-only), always reached through a run the caller's
workspace owns."""

from __future__ import annotations

import uuid
from typing import Literal

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session as DbSession

from app.domain.rules.pack import RULE_PACK_VERSION, RULES, pack_hash
from app.models import AnalysisRun, Finding, RuleResultRow, Snapshot
from app.schemas import (
    FindingOut,
    FindingsPageOut,
    FindingSummaryOut,
    RuleOut,
    RulePackOut,
    RuleResultOut,
    RuleResultsOut,
)
from app.services.views import NotFoundError, severity_counts

SortKey = Literal["severity", "rule", "confidence", "principal"]
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
CONFIDENCE_RANK = {"high": 0, "medium": 1, "low": 2}


def _escape(text: str) -> str:
    return "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def list_findings(
    db: DbSession,
    run: AnalysisRun,
    *,
    rule_id: str | None = None,
    severity: str | None = None,
    confidence: str | None = None,
    principal: str | None = None,
    sort: SortKey = "severity",
    limit: int = 100,
    offset: int = 0,
) -> FindingsPageOut:
    by_severity = severity_counts(db, run.id)
    stmt = select(Finding).where(Finding.run_id == run.id)
    if rule_id:
        stmt = stmt.where(Finding.rule_id == rule_id)
    if severity:
        stmt = stmt.where(Finding.severity == severity)
    if confidence:
        stmt = stmt.where(Finding.confidence == confidence)
    if principal:
        stmt = stmt.where(Finding.principal_arn.ilike(_escape(principal), escape="\\"))
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    severity_order = case(SEVERITY_RANK, value=Finding.severity, else_=9)
    confidence_order = case(CONFIDENCE_RANK, value=Finding.confidence, else_=9)
    order = {
        "severity": (severity_order, Finding.rule_id, Finding.title),
        "rule": (Finding.rule_id, severity_order, Finding.title),
        "confidence": (confidence_order, severity_order, Finding.title),
        "principal": (Finding.principal_arn, severity_order, Finding.title),
    }[sort]
    rows = db.scalars(stmt.order_by(*order, Finding.id).limit(limit).offset(offset))
    return FindingsPageOut(
        items=[FindingSummaryOut.model_validate(r) for r in rows],
        total=int(total),
        by_severity=by_severity,
        rule_pack_version=run.rule_pack_version,
        rule_pack_hash=run.rule_pack_hash,
    )


def get_finding(db: DbSession, run: AnalysisRun, finding_id: uuid.UUID) -> FindingOut:
    row = db.scalar(select(Finding).where(Finding.run_id == run.id, Finding.id == finding_id))
    if row is None:
        raise NotFoundError
    out = FindingOut.model_validate(row)
    out.collected_at = db.scalar(select(Snapshot.collected_at).where(Snapshot.run_id == run.id))
    return out


def rule_results(
    db: DbSession, run: AnalysisRun, *, outcome: str | None = None, rule_id: str | None = None
) -> RuleResultsOut:
    summary: dict[str, dict[str, int]] = {}
    for rid, result, n in db.execute(
        select(RuleResultRow.rule_id, RuleResultRow.outcome, func.count())
        .where(RuleResultRow.run_id == run.id)
        .group_by(RuleResultRow.rule_id, RuleResultRow.outcome)
    ):
        summary.setdefault(str(rid), {})[str(result)] = int(n)
    stmt = select(RuleResultRow).where(RuleResultRow.run_id == run.id)
    if outcome:
        stmt = stmt.where(RuleResultRow.outcome == outcome)
    if rule_id:
        stmt = stmt.where(RuleResultRow.rule_id == rule_id)
    rows = db.scalars(stmt.order_by(RuleResultRow.rule_id, RuleResultRow.subject_key).limit(1000))
    return RuleResultsOut(items=[RuleResultOut.model_validate(r) for r in rows], summary=summary)


def rule_pack() -> RulePackOut:
    return RulePackOut(
        version=RULE_PACK_VERSION,
        hash=pack_hash(),
        rules=[
            RuleOut(
                id=r.id,
                version=r.version,
                title=r.title,
                severity=r.severity,
                rationale=r.rationale,
                evidence_fields=list(r.evidence_fields),
                remediation=r.remediation,
                verification=r.verification,
            )
            for r in RULES
        ],
    )
