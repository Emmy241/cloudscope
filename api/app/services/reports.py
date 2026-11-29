"""Reports (PLAN M6): `report.json` and `report.md`, built only from stored rows.

Every report states:

* scope (account ID, role ARN, regions, mode, source);
* the collection time in UTC with its offset;
* the rule-pack version and hash;
* coverage and collection errors;
* findings, with facts and inferences kept apart;
* checks that were not assessed;
* attack paths;
* the comparison, if requested;
* the limitations;
* the synthetic label.

Hygiene: every value passes the secret-shape redactor before rendering. Markdown escapes
every stored string, because fixture and cloud text is untrusted. The route serves the
report as an attachment with `default-src 'none'` and writes a `report.exported` audit row.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app.domain.inventory.secrets import redact_secrets
from app.models import (
    AnalysisRun,
    AttackPathRow,
    CloudAccount,
    Finding,
    GraphNode,
    RuleResultRow,
    Snapshot,
)

REPORT_VERSION = "1.0"
LIMITATIONS = [
    "Read-only analysis of a point-in-time snapshot. CloudScope never changes the account.",
    "Service control policies, resource control policies, session policies and NotPrincipal "
    "are not evaluated. Policy conditions are not evaluated: they lower confidence instead.",
    "A permissions boundary is not modelled; when one is present, confidence is low.",
    "Bucket policies are evaluated for public access only. Object ACLs, object ownership and "
    "access points are not collected.",
    "Organisation trails managed from another account are not visible.",
    "Login profiles are never collected, so console sign-in is assumed for users without "
    "an active access key.",
    "Attack-path search is bounded (depth 6, 50 paths, 20,000 edges visited) and keeps the "
    "shortest path per entry point and target.",
    "Checks that could not be assessed are listed as such and are never counted as passed.",
    "No findings does not mean the account is secure.",
]
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+\-.!|<>~=])")


def md(value: object) -> str:
    """Escape untrusted text for Markdown: one line, every punctuation mark that Markdown or
    inline HTML could interpret is backslash-escaped."""
    text = " ".join(str(value if value is not None else "—").split())
    return _MD_SPECIAL.sub(r"\\\1", text)


def _utc(moment: datetime | None) -> str | None:
    return moment.astimezone(UTC).isoformat() if moment else None


class ReportNotReadyError(Exception):
    pass


def build(
    db: DbSession, run: AnalysisRun, comparison: dict[str, Any] | None = None
) -> dict[str, Any]:
    if run.status not in ("completed", "partial") or run.rule_pack_version is None:
        raise ReportNotReadyError
    snapshot = db.scalar(select(Snapshot).where(Snapshot.run_id == run.id))
    account = db.get(CloudAccount, run.account_id)
    findings = sorted(
        db.scalars(select(Finding).where(Finding.run_id == run.id)),
        key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.rule_id, f.title),
    )
    results = list(db.scalars(select(RuleResultRow).where(RuleResultRow.run_id == run.id)))
    labels = {
        n.key: n.label for n in db.scalars(select(GraphNode).where(GraphNode.run_id == run.id))
    }
    paths = list(
        db.scalars(
            select(AttackPathRow)
            .where(AttackPathRow.run_id == run.id)
            .order_by(AttackPathRow.position)
        )
    )
    synthetic = bool(run.scope.get("synthetic"))
    by_severity: dict[str, int] = {}
    for f in findings:
        by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
    outcomes: dict[str, int] = {}
    for r in results:
        outcomes[r.outcome] = outcomes.get(r.outcome, 0) + 1
    coverage = run.coverage or {}
    report: dict[str, Any] = {
        "report_version": REPORT_VERSION,
        "generated_at": datetime.now(UTC).isoformat(),
        "label": "SYNTHETIC DATA: not a real AWS account"
        if synthetic
        else "AWS account (read-only analysis)",
        "synthetic": synthetic,
        "scope": {
            "account_label": account.label if account else None,
            "aws_account_id": run.scope.get("aws_account_id"),
            "role_arn": run.scope.get("role_arn"),
            "alias": run.scope.get("alias"),
            "regions": run.scope.get("regions") or [],
            "mode": run.mode,
            "source": run.scope.get("source"),
        },
        "run": {
            "id": str(run.id),
            "number": run.number,
            "status": run.status,
            "collected_at": _utc(snapshot.collected_at) if snapshot else None,
            "started_at": _utc(run.started_at),
            "finished_at": _utc(run.finished_at),
            "collector_version": run.collector_version,
        },
        "rule_pack": {"version": run.rule_pack_version, "hash": run.rule_pack_hash},
        "coverage": {
            "complete": coverage.get("complete"),
            "calls": coverage.get("calls"),
            "by_outcome": coverage.get("by_outcome", {}),
            "collection_errors": coverage.get("gaps", []),
        },
        "summary": {
            "findings": len(findings),
            "findings_by_severity": by_severity,
            "rule_results": outcomes,
            "not_assessed": outcomes.get("not_assessed", 0) + outcomes.get("error", 0),
            "attack_paths": len(paths),
            "path_search": run.path_search,
        },
        "findings": [
            {
                "rule_id": f.rule_id,
                "rule_version": f.rule_version,
                "severity": f.severity,
                "confidence": f.confidence,
                "title": f.title,
                "principal_arn": f.principal_arn,
                "resource_arn": f.resource_arn,
                "rationale": f.rationale,
                "observed": f.facts_json,
                "inferred": f.inferences_json,
                "remediation": f.remediation,
                "example": f.example_json,
                "verification": f.verification,
                "fingerprint": f.fingerprint,
            }
            for f in findings
        ],
        "not_assessed": [
            {
                "rule_id": r.rule_id,
                "subject": r.subject_key,
                "outcome": r.outcome,
                "reason": r.reason,
            }
            for r in sorted(results, key=lambda r: (r.rule_id, r.subject_key))
            if r.outcome in ("not_assessed", "error")
        ],
        "attack_paths": [
            {
                "entry": labels.get(p.entry_node, p.entry_node),
                "target": labels.get(p.target_node, p.target_node),
                "entry_basis": p.entry_basis,
                "confidence": p.confidence,
                "steps": [
                    {
                        "text": s["text"],
                        "kind": s["kind"],
                        "provenance": s["provenance"],
                        "rule_id": s.get("rule_id"),
                        "confidence": s["confidence"],
                    }
                    for s in p.steps_json
                ],
                "fingerprint": p.fingerprint,
            }
            for p in paths
        ],
        "comparison": comparison,
        "limitations": LIMITATIONS,
    }
    redacted, count = redact_secrets(report)
    redacted["redactions"] = count
    out: dict[str, Any] = redacted
    return out


def to_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False, sort_keys=False) + "\n"


def to_markdown(report: dict[str, Any]) -> str:
    s, run, rp, cov, summ = (
        report["scope"],
        report["run"],
        report["rule_pack"],
        report["coverage"],
        report["summary"],
    )
    lines = [
        f"# CloudScope report: run {run['number']}",
        "",
        f"**{md(report['label'])}**",
        "",
        "## Scope",
        "",
        f"- Account: {md(s['aws_account_id'])} ({md(s['account_label'])}, alias {md(s['alias'])})",
        f"- Role: {md(s['role_arn'])}",
        f"- Regions: {md(', '.join(s['regions']) or '—')}",
        f"- Mode: {md(s['mode'])} · source {md(s['source'])}",
        f"- Collected at (UTC): {md(run['collected_at'])}",
        f"- Run status: {md(run['status'])}",
        f"- Rule pack: {md(rp['version'])} · sha256 {md(rp['hash'])}",
        f"- Report generated at (UTC): {md(report['generated_at'])}",
        "",
        "## Coverage",
        "",
        f"- Calls: {md(cov['calls'])} · "
        + ", ".join(f"{md(k)} {md(v)}" for k, v in sorted(cov["by_outcome"].items())),
        f"- Complete: {'yes' if cov['complete'] else 'no: results below may be partial'}",
    ]
    if cov["collection_errors"]:
        lines += ["", "| Operation | Target | Outcome | Code |", "|---|---|---|---|"]
        lines += [
            "| "
            + " | ".join(md(g.get(k)) for k in ("operation", "target", "outcome", "code"))
            + " |"
            for g in cov["collection_errors"]
        ]
    lines += [
        "",
        "## Summary",
        "",
        f"- Findings: {summ['findings']} ("
        + (
            ", ".join(
                f"{n} {md(sev)}"
                for sev, n in sorted(
                    summ["findings_by_severity"].items(),
                    key=lambda kv: SEVERITY_ORDER.get(kv[0], 9),
                )
            )
            or "none"
        )
        + ")",
        f"- Checks not assessed: {summ['not_assessed']}",
        f"- Attack paths: {summ['attack_paths']}",
        "",
        "## Findings",
        "",
    ]
    if not report["findings"]:
        lines.append("No findings. This does not mean the account is secure; see Limitations.")
    for i, f in enumerate(report["findings"], 1):
        lines += [
            f"### {i}\\. {md(f['title'])}",
            "",
            f"- Rule: {md(f['rule_id'])} v{md(f['rule_version'])} · "
            f"severity **{md(f['severity'])}** · confidence {md(f['confidence'])}",
            f"- Principal: {md(f['principal_arn'])}",
            f"- Resource: {md(f['resource_arn'])}",
            "",
            f"Why it matters: {md(f['rationale'])}",
            "",
            "Observed:",
            "",
        ]
        for fact in f["observed"]:
            ev = fact.get("evidence", {})
            lines.append(
                f"- {md(fact.get('text'))} (source {md(ev.get('source_operation'))}: "
                f"{md(ev.get('item'))}{md(ev.get('pointer') or '')})"
            )
        if f["inferred"]:
            lines += ["", "Inferred:", ""]
            for inference in f["inferred"]:
                lines.append(f"- {md(inference.get('text'))}")
                lines += [f"  - Assumes: {md(a)}" for a in inference.get("assumptions", [])]
        lines += [
            "",
            f"Remediation: {md(f['remediation'])}",
            "",
            f"Verification: {md(f['verification'])}",
            "",
        ]
    lines += ["## Not assessed", ""]
    if not report["not_assessed"]:
        lines.append("Every check was assessed.")
    lines += [
        f"- {md(r['rule_id'])} · {md(r['subject'])}: {md(r['reason'])}"
        for r in report["not_assessed"]
    ]
    lines += ["", "## Attack paths", ""]
    if not report["attack_paths"]:
        lines.append("No attack paths within the search bounds.")
    for i, p in enumerate(report["attack_paths"], 1):
        lines += [
            f"### Path {i}: {md(p['entry'])} to {md(p['target'])}",
            "",
            f"Entry: {md(p['entry_basis'])} · confidence {md(p['confidence'])}",
            "",
        ]
        lines += [
            f"{n}\\. {md(step['text'])} ({md(step['provenance'])}"
            + (f", {md(step['rule_id'])}" if step["rule_id"] else "")
            + ")"
            for n, step in enumerate(p["steps"], 1)
        ]
        lines.append("")
    comparison = report.get("comparison")
    if comparison:
        lines += _comparison_md(comparison)
    lines += ["## Limitations", ""]
    lines += [f"- {md(item)}" for item in report["limitations"]]
    if report.get("redactions"):
        lines += ["", f"Secret-shaped values redacted: {report['redactions']}"]
    return "\n".join(lines) + "\n"


def _comparison_md(c: dict[str, Any]) -> list[str]:
    counts = c["counts"]
    lines = [
        f"## Comparison with run {c['base']['number']} ({md(c['base'].get('source'))})",
        "",
    ]
    lines += [f"- Warning: {md(w)}" for w in c["warnings"]]
    f, p, inv = counts["findings"], counts["paths"], counts["inventory"]
    lines += [
        f"- Findings: new {f['new']} · persisting {f['persisting']} · resolved {f['resolved']} · "
        f"not re\\-assessed {f['not_reassessed']}",
        f"- Attack paths: new {p['new']} · persisting {p['persisting']} · resolved {p['resolved']}",
        "- Inventory: " + " · ".join(f"{md(k.replace('_', ' '))} {v}" for k, v in inv.items()),
        "",
    ]
    for status in ("new", "resolved", "not_reassessed"):
        for item in c["findings"][status]:
            lines.append(
                f"- {md(status.replace('_', ' '))}: {md(item['rule_id'])} "
                f"{md(item.get('title') or item.get('subject'))}"
                + (f" ({md(item['why'])})" if item.get("why") else "")
            )
    lines.append("")
    return lines
