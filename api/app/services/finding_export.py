"""Export a run's findings as `finding-exchange` v1 (ControlRoom's contract, vendored unchanged
at `contracts/finding-exchange/v1/`).

* Every finding stored for the run is `open` (it was found in this run).
* With a comparison base, a base finding the comparison classed `resolved` (re-assessed and
  no longer found) is exported as `resolved`. One classed `not_reassessed` is exported as
  `not_retested`. Consumers only resolve on `resolved`, so lost coverage never closes
  anything.
* Coverage counts rule results: `finding`, `passed`, `skipped` (= not assessed) and `error`.
* Observed facts and inferences stay in separate fields. Every string is clipped to the
  schema's limits; titles lose control characters and angle brackets. The document passes
  the secret-shape redactor before it leaves.
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app.domain.inventory.secrets import redact_secrets
from app.models import AnalysisRun, CloudAccount, Finding, RuleResultRow, Snapshot
from app.services.reports import LIMITATIONS

FORMAT_VERSION = "1.0"
TOOL_VERSION = "0.1.0"
MAX_FINDINGS = 2000
_TEXT = 4000
_SHORT = 200
_CONTROL = re.compile(r"[\x00-\x1f]")

# Indicative only (the contract says consumers drop hints they do not know).
FRAMEWORK_HINTS: dict[str, tuple[str, ...]] = {
    "CS-IAM-001": ("NIST-CSF:PR.AA-05",),
    "CS-IAM-002": ("NIST-CSF:PR.AA-05",),
    "CS-IAM-003": ("NIST-CSF:PR.AA-05",),
    "CS-S3-001": ("NIST-CSF:PR.DS-01",),
    "CS-S3-002": ("NIST-CSF:PR.DS-01",),
    "CS-LOG-001": ("NIST-CSF:PR.PS-04", "NIST-CSF:DE.CM-01"),
    "CS-IAM-004": ("NIST-CSF:PR.AA-01",),
    "CS-ACCT-001": ("NIST-CSF:PR.AA-03",),
}
_OUTCOME = {"finding": "finding", "passed": "passed", "not_assessed": "skipped", "error": "error"}


def _clip(text: object, limit: int = _TEXT) -> str:
    value = str(text if text is not None else "").replace(chr(0), "")
    return value if len(value) <= limit else value[: limit - 1] + "…"


def _short(text: object) -> str:
    return _clip(_CONTROL.sub(" ", str(text)), _SHORT) or "-"


def _title(text: object) -> str:
    cleaned = _CONTROL.sub(" ", str(text)).replace("<", "(").replace(">", ")")
    return _clip(cleaned, 300) or "-"


def _observed(finding: Finding) -> str:
    lines = []
    for fact in finding.facts_json:
        ev = fact.get("evidence", {})
        lines.append(
            f"{fact.get('text')} [source {ev.get('source_operation')}: "
            f"{ev.get('item')}{ev.get('pointer') or ''}, collected {ev.get('collected_at')}]"
        )
    return _clip("\n".join(lines))


def _inference(finding: Finding) -> str:
    lines = []
    for inference in finding.inferences_json:
        lines.append(str(inference.get("text")))
        lines += [f"Assumes: {a}" for a in inference.get("assumptions", [])]
    return _clip("\n".join(lines) or "None: this finding is directly observed.")


def _finding(finding: Finding, status: str) -> dict[str, Any]:
    principal, resource = finding.principal_arn, finding.resource_arn
    identifier = principal or resource or "account"
    remediation = finding.remediation
    if finding.example_json:
        remediation += "\nExample (guidance only):\n" + json.dumps(finding.example_json, indent=1)
    out: dict[str, Any] = {
        "key": _short(f"CS|{finding.fingerprint}"),
        "rule_id": finding.rule_id,
        "rule_version": finding.rule_version,
        "title": _title(finding.title),
        "severity": finding.severity,
        "confidence": finding.confidence,
        "status": status,
        "asset_hint": {
            "type": "iam_principal" if principal else "cloud_resource",
            "identifier": _short(identifier),
            "display": _title(resource if principal and resource else identifier),
        },
        "observed": _observed(finding),
        "inference": _inference(finding),
        "impact": _clip(finding.rationale),
        "remediation": _clip(remediation),
        "verification": _clip(finding.verification),
    }
    hints = FRAMEWORK_HINTS.get(finding.rule_id)
    if hints:
        out["framework_hints"] = list(hints)
    return out


def export(
    db: DbSession, run: AnalysisRun, comparison: dict[str, Any] | None = None
) -> dict[str, Any]:
    account = db.get(CloudAccount, run.account_id)
    snapshot = db.scalar(select(Snapshot).where(Snapshot.run_id == run.id))
    current = list(db.scalars(select(Finding).where(Finding.run_id == run.id)))
    findings = [_finding(f, "open") for f in current]
    if comparison is not None:
        statuses = {
            item["fingerprint"]: status
            for key, status in (("resolved", "resolved"), ("not_reassessed", "not_retested"))
            for item in comparison["findings"][key]
            if item.get("fingerprint")
        }
        base_rows = db.scalars(
            select(Finding).where(
                Finding.run_id == uuid.UUID(str(comparison["base"]["run_id"])),
                Finding.fingerprint.in_(list(statuses)),
            )
        )
        findings += [_finding(f, statuses[f.fingerprint]) for f in base_rows]
    outcomes: dict[str, int] = {}
    for result in db.scalars(select(RuleResultRow.outcome).where(RuleResultRow.run_id == run.id)):
        key = _OUTCOME[result]
        outcomes[key] = outcomes.get(key, 0) + 1
    scope = run.scope
    document: dict[str, Any] = {
        "format": "finding-exchange",
        "format_version": FORMAT_VERSION,
        "source": {
            "tool": "cloudscope",
            "tool_version": TOOL_VERSION,
            "run_id": str(run.id),
            "generated_at": datetime.now(UTC).isoformat(),
            "scope": {
                "label": _title(
                    f"AWS account {scope.get('aws_account_id')}"
                    + (f" ({account.label})" if account else "")
                    + f", run {run.number}"
                ),
                "details": {
                    "aws_account_id": _short(scope.get("aws_account_id")),
                    "role_arn": _short(scope.get("role_arn")),
                    "regions": _short(", ".join(scope.get("regions") or []) or "none"),
                    "mode": _short(run.mode),
                    "source": _short(scope.get("source") or "unknown"),
                    "rule_pack_version": _short(run.rule_pack_version),
                    "rule_pack_hash": _short(run.rule_pack_hash),
                    "collected_at": _short(
                        snapshot.collected_at.astimezone(UTC).isoformat() if snapshot else "unknown"
                    ),
                    "status": _short(run.status),
                    "compared_with_run": comparison["base"]["number"] if comparison else None,
                },
            },
            "is_demo": bool(scope.get("synthetic")),
        },
        "coverage": {"tests_total": sum(outcomes.values()), "by_outcome": outcomes},
        "findings": findings[:MAX_FINDINGS],
        "limitations": [_clip(item) for item in LIMITATIONS],
    }
    redacted, _ = redact_secrets(document)
    out: dict[str, Any] = redacted
    return out
