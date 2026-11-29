"""Snapshot comparison on the real scenario pipeline (PLAN M6 exit tests), without a DB:
s1 -> s6 shows the fixes as resolved; s1 -> s5 marks lost coverage `not_reassessed`."""

from __future__ import annotations

import re
from functools import cache
from pathlib import Path

from app.collector.collect import collect
from app.collector.fixture.api import FixtureCloudApi
from app.collector.fixture.bundle import validate_bytes
from app.domain.compare import RunData, compare, warnings
from app.domain.graph.build import build_graph
from app.domain.graph.paths import find_paths, summary
from app.domain.inventory.normalise import key_hasher, normalise
from app.domain.rules.pack import RULE_PACK_VERSION, pack_hash, run_pack, view_from_collection
from app.services.reports import md

SCENARIOS = Path(__file__).parents[2] / "fixtures" / "scenarios"


@cache
def run_data(name: str, number: int = 1) -> RunData:
    bundle = validate_bytes((SCENARIOS / name / "bundle.json").read_bytes())
    collection = collect(FixtureCloudApi(bundle), lambda: bundle.collected_at)
    items = normalise(collection, key_hasher("x" * 40))
    view = view_from_collection(collection, items)
    results = run_pack(view)
    graph = build_graph(view, results)
    data = RunData(
        run_id=name,
        number=number,
        mode="fixture",
        rule_pack_version=RULE_PACK_VERSION,
        rule_pack_hash=pack_hash(),
        regions=["eu-west-1"],
        aws_account_id="111122223333",
        source=name,
        collected_at=bundle.collected_at.isoformat(),
    )
    for r in results:
        data.results[(r.rule_id, r.subject_key)] = (r.outcome, r.reason)
        if r.finding:
            data.findings[r.finding.fingerprint] = {
                "rule_id": r.rule_id,
                "title": r.finding.title,
                "severity": r.finding.severity,
                "subject": r.subject_key,
            }
    for item in items:
        data.items[(item.kind, item.natural_key)] = {
            "name": item.name,
            "arn": item.arn,
            "attributes": item.attributes,
        }
    for p in find_paths(graph).paths:
        data.paths[p.fingerprint] = {"summary": summary(graph, p)}
    return data


def _titles(items: list[dict[str, object]]) -> set[str]:
    return {str(i.get("title") or f"{i['rule_id']} {i['subject']}") for i in items}


def test_s1_to_s6_resolves_the_passrole_escalation_and_its_path() -> None:
    result = compare(run_data("s1-passrole-escalation"), run_data("s6-remediated", 2))
    resolved = result["findings"]["resolved"]
    assert "dev-alice can escalate to ops-automation through lambda.amazonaws.com" in _titles(
        resolved
    )
    assert all(r["why"] == "The current run assessed this and it passed." for r in resolved)
    assert "ops-automation is admin-equivalent" in _titles(result["findings"]["persisting"])
    assert result["findings"]["not_reassessed"] == []
    resolved_paths = [p["summary"] for p in result["paths"]["resolved"]]
    assert (
        "dev-alice → CAN_PASS_ROLE_TO → ops-automation → ADMIN_EQUIVALENT → "
        "Account administrator (111122223333)"
    ) in resolved_paths
    changed = {p["name"] for p in result["inventory"]["policies_changed"]}
    assert "lambda-deploy" in changed


def test_s3_to_s6_resolves_group_admin_and_stale_key() -> None:
    result = compare(run_data("s3-group-wildcard-stale-key"), run_data("s6-remediated", 2))
    rules = {f["rule_id"] for f in result["findings"]["resolved"]}
    assert {"CS-IAM-001", "CS-IAM-004"} <= rules


def test_s2_and_s4_to_s6_resolve_trust_bucket_and_trail_findings() -> None:
    s2 = compare(run_data("s2-external-trust"), run_data("s6-remediated", 2))
    assert {f["rule_id"] for f in s2["findings"]["resolved"]} == {"CS-IAM-003"}
    s4 = compare(run_data("s4-public-bucket-no-trail"), run_data("s6-remediated", 2))
    assert {f["rule_id"] for f in s4["findings"]["resolved"]} == {"CS-S3-001", "CS-LOG-001"}


def test_s1_to_s5_marks_the_denied_bucket_not_reassessed_never_resolved() -> None:
    result = compare(run_data("s1-passrole-escalation"), run_data("s5-partial-coverage", 2))
    lost = {(i["rule_id"], i["subject"]) for i in result["findings"]["not_reassessed"]}
    assert ("CS-S3-001", "customer-exports") in lost
    assert ("CS-LOG-001", "account") in lost
    assert all(i["base_outcome"] == "passed" for i in result["findings"]["not_reassessed"])
    assert result["findings"]["resolved"] == []
    assert len(result["findings"]["persisting"]) == 2


def test_a_finding_whose_rule_could_not_run_is_not_reassessed() -> None:
    base = run_data("s3-group-wildcard-stale-key")
    current = RunData(**{**base.__dict__, "run_id": "c", "findings": {}, "results": {}})
    current.results[("CS-IAM-001", "account")] = ("not_assessed", "GAAD was denied.")
    current.results[("CS-IAM-004", "account")] = ("error", "The rule failed to run.")
    result = compare(base, current)
    statuses = {f["rule_id"]: f["why"] for f in result["findings"]["not_reassessed"]}
    assert statuses["CS-IAM-001"] == "GAAD was denied."
    assert result["findings"]["resolved"] == []


def test_a_removed_subject_is_resolved() -> None:
    base = run_data("s3-group-wildcard-stale-key")
    current = RunData(**{**base.__dict__, "run_id": "c", "findings": {}, "results": {}})
    result = compare(base, current)
    assert {f["why"] for f in result["findings"]["resolved"]} == {
        "The subject no longer exists in the current run."
    }


def test_identical_runs_have_no_changes() -> None:
    result = compare(run_data("s1-passrole-escalation"), run_data("s1-passrole-escalation", 2))
    counts = result["counts"]
    assert counts["findings"]["new"] == counts["findings"]["resolved"] == 0
    assert sum(counts["inventory"].values()) == 0
    assert counts["paths"]["new"] == counts["paths"]["resolved"] == 0
    assert result["warnings"] == []


def test_warnings_for_mode_rule_pack_regions_and_source() -> None:
    base = run_data("s1-passrole-escalation")
    current = RunData(
        **{
            **base.__dict__,
            "mode": "aws",
            "rule_pack_version": "2.0.0",
            "rule_pack_hash": "0" * 64,
            "regions": ["us-east-1"],
            "source": "upload",
        }
    )
    text = " ".join(warnings(base, current))
    for expected in ("collection modes", "rule packs", "region scope", "data sources"):
        assert expected in text


def test_markdown_escaping_neutralises_injection() -> None:
    hostile = "[click](javascript:alert(1)) <img src=x onerror=alert(1)> # head\n| a | b |"
    escaped = md(hostile)
    assert "\n" not in escaped
    # Every Markdown/HTML control character is preceded by a backslash.
    assert not re.search(r"(?<!\\)[\[\]()<>|#*_`!]", escaped)
    assert escaped.startswith("\\[click\\]\\(javascript:alert\\(1\\)\\)")
    assert md(None) == "—"
