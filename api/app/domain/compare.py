"""Snapshot comparison (PLAN M6). Pure functions over plain data loaded from stored rows.

Findings are matched by fingerprint:

* **new**: in the current run only.
* **persisting**: in both runs.
* **resolved**: in the base run only, *and* the current run assessed the same rule and
  subject (the result is `passed` or a different finding), or the subject no longer exists
  while the rule ran normally.
* **not_reassessed**: in the base run, but the current run could not answer for that rule
  and subject (`not_assessed` or `error`, for the subject or the whole rule).

A check that previously *passed* and is now `not_assessed` is also listed as
`not_reassessed`, so lost coverage is never silent (threat T8).

Inventory changes cover principals added, removed or changed, and policy document changes.
Paths are matched by fingerprint (new, persisting or resolved).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

PRINCIPAL_KINDS = ("user", "group", "role")
POLICY_KINDS = ("managed_policy", "inline_policy")
UNANSWERED = ("not_assessed", "error")


@dataclass
class RunData:
    run_id: str
    number: int
    mode: str
    rule_pack_version: str | None
    rule_pack_hash: str | None
    regions: list[str]
    aws_account_id: str
    source: str
    collected_at: str | None
    # fingerprint -> {rule_id, severity, confidence, title, principal_arn, resource_arn, subject}
    findings: dict[str, dict[str, Any]] = field(default_factory=dict)
    # (rule_id, subject_key) -> (outcome, reason)
    results: dict[tuple[str, str], tuple[str, str | None]] = field(default_factory=dict)
    # (kind, natural_key) -> {name, arn, attributes}
    items: dict[tuple[str, str], dict[str, Any]] = field(default_factory=dict)
    # fingerprint -> {entry, target, length, confidence, summary}
    paths: dict[str, dict[str, Any]] = field(default_factory=dict)


def warnings(base: RunData, current: RunData) -> list[str]:
    out = []
    if base.aws_account_id != current.aws_account_id:
        out.append(
            f"Different AWS accounts ({base.aws_account_id} and {current.aws_account_id}): "
            "the comparison is not meaningful."
        )
    if base.mode != current.mode:
        out.append(f"Different collection modes: {base.mode} and {current.mode}.")
    if base.source != current.source:
        out.append(f"Different data sources: {base.source} and {current.source}.")
    if (base.rule_pack_version, base.rule_pack_hash) != (
        current.rule_pack_version,
        current.rule_pack_hash,
    ):
        out.append(
            f"Different rule packs: {base.rule_pack_version} and {current.rule_pack_version}. "
            "Changes may come from the rules, not the account."
        )
    if sorted(base.regions) != sorted(current.regions):
        out.append(
            f"Different region scope: {', '.join(base.regions) or 'none'} and "
            f"{', '.join(current.regions) or 'none'}."
        )
    if base.collected_at and current.collected_at and base.collected_at > current.collected_at:
        out.append("The base run was collected after the current run.")
    return out


def _rule_blocked(current: RunData, rule_id: str) -> tuple[str, str | None] | None:
    """A rule that could not run at all reports one account-level unanswered result."""
    outcome = current.results.get((rule_id, "account"))
    if outcome and outcome[0] in UNANSWERED:
        return outcome
    return None


def _status_of_missing(base_finding: dict[str, Any], current: RunData) -> tuple[str, str]:
    rule_id, subject = base_finding["rule_id"], base_finding["subject"]
    blocked = _rule_blocked(current, rule_id)
    if blocked:
        return "not_reassessed", blocked[1] or f"{rule_id} could not run."
    result = current.results.get((rule_id, subject))
    if result is None:
        return "resolved", "The subject no longer exists in the current run."
    outcome, reason = result
    if outcome in UNANSWERED:
        return "not_reassessed", reason or f"{rule_id} could not assess {subject}."
    if outcome == "passed":
        return "resolved", "The current run assessed this and it passed."
    return "resolved", "The current run reports a different finding for this subject."


def compare_findings(base: RunData, current: RunData) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {
        "new": [],
        "persisting": [],
        "resolved": [],
        "not_reassessed": [],
    }
    for fingerprint, finding in sorted(current.findings.items()):
        bucket = "persisting" if fingerprint in base.findings else "new"
        out[bucket].append({**finding, "fingerprint": fingerprint})
    for fingerprint, finding in sorted(base.findings.items()):
        if fingerprint in current.findings:
            continue
        status, why = _status_of_missing(finding, current)
        out[status].append({**finding, "fingerprint": fingerprint, "why": why})
    # Checks that passed before and could not be answered now: lost coverage.
    reported = {(f["rule_id"], f["subject"]) for f in out["not_reassessed"]}
    for (rule_id, subject), (outcome, _) in sorted(base.results.items()):
        if outcome != "passed" or (rule_id, subject) in reported:
            continue
        now = current.results.get((rule_id, subject)) or _rule_blocked(current, rule_id)
        if now and now[0] in UNANSWERED:
            out["not_reassessed"].append(
                {
                    "rule_id": rule_id,
                    "subject": subject,
                    "base_outcome": "passed",
                    "why": now[1] or f"{rule_id} could not assess {subject}.",
                }
            )
    return out


def _changed(a: dict[str, Any], b: dict[str, Any]) -> list[str]:
    keys = sorted(set(a) | set(b))
    return [k for k in keys if a.get(k) != b.get(k) and k not in ("gaps",)]


def compare_inventory(base: RunData, current: RunData) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {
        "principals_added": [],
        "principals_removed": [],
        "principals_changed": [],
        "policies_changed": [],
        "policies_added": [],
        "policies_removed": [],
    }
    keys = sorted(set(base.items) | set(current.items))
    for kind, key in keys:
        if kind not in PRINCIPAL_KINDS + POLICY_KINDS:
            continue
        before, after = base.items.get((kind, key)), current.items.get((kind, key))
        principal = kind in PRINCIPAL_KINDS
        name = (after or before or {}).get("name", key)
        entry = {"kind": kind, "key": key, "name": name}
        if before is None:
            out["principals_added" if principal else "policies_added"].append(entry)
        elif after is None:
            out["principals_removed" if principal else "policies_removed"].append(entry)
        else:
            fields = _changed(before["attributes"], after["attributes"])
            if not fields:
                continue
            if principal:
                out["principals_changed"].append({**entry, "fields": fields})
            elif "document" in fields:
                out["policies_changed"].append({**entry, "fields": fields})
    return out


def compare_paths(base: RunData, current: RunData) -> dict[str, list[dict[str, Any]]]:
    return {
        "new": [
            {**p, "fingerprint": fp}
            for fp, p in sorted(current.paths.items())
            if fp not in base.paths
        ],
        "persisting": [
            {**p, "fingerprint": fp} for fp, p in sorted(current.paths.items()) if fp in base.paths
        ],
        "resolved": [
            {**p, "fingerprint": fp}
            for fp, p in sorted(base.paths.items())
            if fp not in current.paths
        ],
    }


def compare(base: RunData, current: RunData) -> dict[str, Any]:
    findings = compare_findings(base, current)
    inventory = compare_inventory(base, current)
    paths = compare_paths(base, current)
    return {
        "base": {
            "run_id": base.run_id,
            "number": base.number,
            "source": base.source,
            "collected_at": base.collected_at,
        },
        "current": {
            "run_id": current.run_id,
            "number": current.number,
            "source": current.source,
            "collected_at": current.collected_at,
        },
        "warnings": warnings(base, current),
        "findings": findings,
        "inventory": inventory,
        "paths": paths,
        "counts": {
            "findings": {k: len(v) for k, v in findings.items()},
            "inventory": {k: len(v) for k, v in inventory.items()},
            "paths": {k: len(v) for k, v in paths.items()},
        },
    }
