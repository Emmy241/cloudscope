"""Findings and rule results end to end against Postgres (M4).

AC: rules with stable ID/version/rationale/evidence; S3 and CloudTrail fixtures detected;
not_assessed is stored and never shown as passed; facts and inferences are kept apart.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import pytest
from sqlalchemy import select

from app.domain.rules.pack import RULE_PACK_VERSION, pack_hash
from app.models import Finding, RuleResultRow, WorkspaceRole
from tests.integration.conftest import Actor, World

pytestmark = pytest.mark.integration

SCENARIOS = Path(__file__).parents[2] / "fixtures" / "scenarios"


def _setup(world: World) -> tuple[Actor, Actor, str]:
    owner, viewer = world.actor("alice"), world.actor("erin")
    workspace = world.workspace("acme", owner.user)
    world.add_member(workspace, viewer.user, WorkspaceRole.VIEWER)
    return owner, viewer, f"/api/workspaces/{workspace.id}"


def q(url: str, params: dict[str, Any]) -> str:
    return f"{url}?{urlencode(params)}"


def _expected(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(
        (SCENARIOS / name / "expected.json").read_text(encoding="utf-8")
    )
    return data


@pytest.mark.parametrize(
    "name",
    [
        "s1-passrole-escalation",
        "s2-external-trust",
        "s3-group-wildcard-stale-key",
        "s4-public-bucket-no-trail",
        "s5-partial-coverage",
        "s6-remediated",
    ],
)
def test_stored_findings_match_the_golden_file(world: World, name: str) -> None:
    owner, _, base = _setup(world)
    run = world.fixture_run(owner, base.rsplit("/", 1)[-1], name)
    expected = _expected(name)
    assert run["rule_pack_version"] == RULE_PACK_VERSION
    assert run["rule_pack_hash"] == pack_hash() == expected["rule_pack"]["hash"]
    page = owner.get(q(f"{base}/runs/{run['id']}/findings", {"limit": 500})).json()
    stored = sorted(
        (
            {
                k: f[k]
                for k in (
                    "rule_id",
                    "severity",
                    "confidence",
                    "principal_arn",
                    "resource_arn",
                    "title",
                )
            }
            for f in page["items"]
        ),
        key=lambda f: (f["rule_id"], f["principal_arn"] or "", f["resource_arn"] or ""),
    )
    assert stored == expected["findings"]
    results = owner.get(f"{base}/runs/{run['id']}/rule-results").json()
    assert results["summary"] == {k: v for k, v in expected["rule_results"].items() if v}
    assert sum(page["by_severity"].values()) == page["total"] == len(expected["findings"])


def test_finding_detail_separates_facts_and_inferences(world: World) -> None:
    owner, viewer, base = _setup(world)
    run = world.fixture_run(owner, base.rsplit("/", 1)[-1], "s1-passrole-escalation")
    page = viewer.get(q(f"{base}/runs/{run['id']}/findings", {"rule_id": "CS-IAM-002"}))
    assert page.status_code == 200 and page.json()["total"] == 1
    finding_id = page.json()["items"][0]["id"]
    detail = viewer.get(f"{base}/runs/{run['id']}/findings/{finding_id}").json()
    assert detail["severity"] == "critical" and detail["rule_version"] == "1.0"
    assert detail["facts"] and detail["inferences"]
    for fact in detail["facts"]:
        evidence = fact["evidence"]
        assert evidence["source_operation"] and evidence["collected_at"] and evidence["item"]
        assert "assumptions" not in fact
    for inference in detail["inferences"]:
        assert inference["assumptions"] and "evidence" not in inference
    assert detail["remediation"] and detail["verification"] and detail["rationale"]
    assert detail["example"]["Statement"][0]["Action"] == "iam:PassRole"
    assert detail["collected_at"] is not None


def test_s4_detects_public_bucket_and_cloudtrail(world: World) -> None:
    owner, _, base = _setup(world)
    run = world.fixture_run(owner, base.rsplit("/", 1)[-1], "s4-public-bucket-no-trail")
    page = owner.get(f"{base}/runs/{run['id']}/findings").json()
    assert {f["rule_id"] for f in page["items"]} == {"CS-S3-001", "CS-LOG-001"}
    assert run["findings_by_severity"] == {"high": 1, "medium": 1}


def test_s5_denied_bucket_is_not_assessed_not_passed(world: World) -> None:
    owner, _, base = _setup(world)
    run = world.fixture_run(owner, base.rsplit("/", 1)[-1], "s5-partial-coverage")
    assert run["status"] == "partial"
    results = owner.get(
        q(f"{base}/runs/{run['id']}/rule-results", {"rule_id": "CS-S3-001"})
    ).json()["items"]
    by_subject = {r["subject_key"]: r for r in results}
    assert by_subject["customer-exports"]["outcome"] == "not_assessed"
    assert "not collected" in by_subject["customer-exports"]["reason"]
    passed = owner.get(q(f"{base}/runs/{run['id']}/rule-results", {"outcome": "passed"})).json()[
        "items"
    ]
    assert ("CS-S3-001", "customer-exports") not in {
        (r["rule_id"], r["subject_key"]) for r in passed
    }


def test_filters_sorting_and_validation(world: World) -> None:
    owner, _, base = _setup(world)
    run = world.fixture_run(owner, base.rsplit("/", 1)[-1], "s1-passrole-escalation")
    url = f"{base}/runs/{run['id']}/findings"
    items = owner.get(url).json()["items"]
    assert [f["severity"] for f in items] == ["critical", "high"]  # severity order
    assert [f["rule_id"] for f in owner.get(q(url, {"sort": "rule"})).json()["items"]] == [
        "CS-IAM-001",
        "CS-IAM-002",
    ]
    assert owner.get(q(url, {"severity": "low"})).json()["total"] == 0
    assert owner.get(q(url, {"principal": "dev-alice"})).json()["total"] == 1
    assert owner.get(q(url, {"principal": "%"})).json()["total"] == 0  # escaped wildcard
    assert owner.get(q(url, {"rule_id": "x' OR 1=1"})).status_code == 422
    assert owner.get(q(url, {"sort": "title; drop"})).status_code == 422
    assert owner.get(q(url, {"severity": "urgent"})).status_code == 422


def test_findings_of_another_workspace_are_not_found(world: World) -> None:
    owner, _, base = _setup(world)
    run = world.fixture_run(owner, base.rsplit("/", 1)[-1], "s1-passrole-escalation")
    finding_id = owner.get(f"{base}/runs/{run['id']}/findings").json()["items"][0]["id"]
    other = world.actor("mallory")
    other_ws = world.workspace("globex", other.user)
    other_base = f"/api/workspaces/{other_ws.id}"
    other_run = world.fixture_run(other, other_ws.id, "s2-external-trust")
    # A finding ID from acme under globex's own run: not found, not leaked.
    resp = other.get(f"{other_base}/runs/{other_run['id']}/findings/{finding_id}")
    assert resp.status_code == 404


def test_rules_page_lists_every_rule_with_metadata(world: World) -> None:
    _, viewer, base = _setup(world)
    pack = viewer.get(f"{base}/rules").json()
    assert pack["version"] == RULE_PACK_VERSION and pack["hash"] == pack_hash()
    assert len(pack["rules"]) == 8
    for rule in pack["rules"]:
        assert rule["rationale"] and rule["evidence_fields"] and rule["version"]


def test_rows_cascade_and_carry_the_workspace(world: World) -> None:
    owner, _, base = _setup(world)
    run = world.fixture_run(owner, base.rsplit("/", 1)[-1], "s3-group-wildcard-stale-key")
    with world.database.session_factory() as db:
        rows = db.scalars(select(Finding).where(Finding.run_id == run["id"])).all()
        assert rows and all(str(r.workspace_id) == base.rsplit("/", 1)[-1] for r in rows)
        results = db.scalars(select(RuleResultRow).where(RuleResultRow.run_id == run["id"]))
        linked = [r for r in results if r.outcome == "finding"]
        assert linked and all(r.finding_id is not None for r in linked)
        # No full access key ID anywhere in findings or results.
        text = json.dumps([[r.title, r.facts_json] for r in rows])
        assert "AKIACILEGACY1EXAMPLE" not in text
