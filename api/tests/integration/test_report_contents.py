"""Comparison and reports end to end against Postgres (M6).

AC: re-analysis supports snapshot comparison; reports include scope, timestamp, rule version
and limitations; report numbers equal DB counts; no secret-shaped values; Markdown injection
is neutralised; exports are attachments with a strict CSP and an audit row.
"""

from __future__ import annotations

import json
import re
from typing import Any

import pytest
from sqlalchemy import func, select

from app.domain.rules.pack import RULE_PACK_VERSION, pack_hash
from app.models import AttackPathRow, AuditEvent, Finding, RuleResultRow
from app.services.reports import LIMITATIONS
from tests.integration.conftest import Actor, World

pytestmark = pytest.mark.integration

SECRET_SHAPES = [
    re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"(?:FwoGZXIvYXdz|IQoJb3JpZ2lu)[A-Za-z0-9/+=]{16,}"),
]


class Acme:
    def __init__(self, world: World) -> None:
        self.world = world
        self.owner: Actor = world.actor("alice")
        self.workspace = world.workspace("acme", self.owner.user)
        self.base = f"/api/workspaces/{self.workspace.id}"

    def run(self, scenario: str) -> dict[str, Any]:
        return self.world.fixture_run(self.owner, self.workspace.id, scenario)

    def report(self, run_id: str, fmt: str = "json", compare_to: str | None = None) -> Any:
        query = f"?format={fmt}" + (f"&compare_to={compare_to}" if compare_to else "")
        return self.owner.get(f"{self.base}/runs/{run_id}/report{query}")


@pytest.fixture
def acme(world: World) -> Acme:
    return Acme(world)


def test_json_report_states_scope_timestamp_rule_pack_and_limitations(acme: Acme) -> None:
    run = acme.run("s5-partial-coverage")
    resp = acme.report(run["id"])
    assert resp.status_code == 200
    report = resp.json()
    assert report["label"].startswith("SYNTHETIC DATA") and report["synthetic"] is True
    scope = report["scope"]
    assert scope["aws_account_id"] == "111122223333"
    assert scope["role_arn"] and scope["regions"] and scope["mode"] == "fixture"
    assert report["run"]["collected_at"].endswith("+00:00")  # UTC with an explicit offset
    assert report["rule_pack"] == {"version": RULE_PACK_VERSION, "hash": pack_hash()}
    assert report["coverage"]["complete"] is False
    assert {g["operation"] for g in report["coverage"]["collection_errors"]} >= {
        "s3:GetBucketPolicy",
        "cloudtrail:GetEventSelectors",
    }
    assert report["limitations"] == LIMITATIONS
    assert any(r["subject"] == "customer-exports" for r in report["not_assessed"])
    for finding in report["findings"]:
        assert finding["observed"] and "evidence" in finding["observed"][0]


def test_markdown_report_has_every_section(acme: Acme) -> None:
    run = acme.run("s1-passrole-escalation")
    text = acme.report(run["id"], "md").text
    for heading in (
        "## Scope",
        "## Coverage",
        "## Summary",
        "## Findings",
        "## Not assessed",
        "## Attack paths",
        "## Limitations",
    ):
        assert f"\n{heading}\n" in text
    assert "**SYNTHETIC DATA: not a real AWS account**" in text
    assert re.search(r"Collected at \(UTC\): \d{4}-\d{2}-\d{2}", text.replace("\\", ""))
    assert f"Rule pack: {RULE_PACK_VERSION.replace('.', chr(92) + '.')}" in text
    assert "No findings does not mean the account is secure" in text.replace("\\", "")


def test_report_numbers_equal_database_counts(acme: Acme) -> None:
    run = acme.run("s4-public-bucket-no-trail")
    report = acme.report(run["id"]).json()
    with acme.world.database.session_factory() as db:
        findings = db.scalar(
            select(func.count()).select_from(Finding).where(Finding.run_id == run["id"])
        )
        paths = db.scalar(
            select(func.count()).select_from(AttackPathRow).where(AttackPathRow.run_id == run["id"])
        )
        by_severity = dict(
            db.execute(
                select(Finding.severity, func.count())
                .where(Finding.run_id == run["id"])
                .group_by(Finding.severity)
            ).all()
        )
        outcomes = dict(
            db.execute(
                select(RuleResultRow.outcome, func.count())
                .where(RuleResultRow.run_id == run["id"])
                .group_by(RuleResultRow.outcome)
            ).all()
        )
    summary = report["summary"]
    assert summary["findings"] == len(report["findings"]) == findings
    assert summary["findings_by_severity"] == by_severity
    assert summary["attack_paths"] == len(report["attack_paths"]) == paths
    assert summary["rule_results"] == outcomes
    md = acme.report(run["id"], "md").text
    assert f"- Findings: {findings} (" in md
    assert f"- Attack paths: {paths}" in md


def test_exports_are_attachments_with_strict_csp_and_an_audit_row(acme: Acme) -> None:
    run = acme.run("s1-passrole-escalation")
    for fmt, media in (("json", "application/json"), ("md", "text/markdown")):
        resp = acme.report(run["id"], fmt)
        assert resp.headers["content-type"].startswith(media)
        assert resp.headers["content-disposition"] == (
            f'attachment; filename="cloudscope-run-{run["number"]}-report.{fmt}"'
        )
        assert resp.headers["content-security-policy"].startswith("default-src 'none'")
        assert resp.headers["x-content-type-options"] == "nosniff"
    with acme.world.database.session_factory() as db:
        events = db.scalars(
            select(AuditEvent)
            .where(
                AuditEvent.action == "report.exported",
                AuditEvent.resource_id == str(run["id"]),
            )
            .order_by(AuditEvent.occurred_at)
        ).all()
    assert [e.details["format"] for e in events] == ["json", "md"]
    assert all(e.actor_id == acme.owner.user.id for e in events)


def test_canary_secrets_in_stored_rows_never_reach_either_format(acme: Acme) -> None:
    run = acme.run("s1-passrole-escalation")
    canaries = [
        "AKIA" + "CANARYKEY0000EXAMPLE"[:16],
        "-----BEGIN RSA PRIVATE KEY-----",  # gitleaks:allow
        "FwoGZXIvYXdz" + "Q" * 40,
    ]
    with acme.world.database.session_factory() as db:
        finding = db.scalars(select(Finding).where(Finding.run_id == run["id"])).first()
        assert finding is not None
        finding.title = "leak " + " ".join(canaries)
        finding.remediation = canaries[0]
        db.commit()
    json_text = acme.report(run["id"]).text
    md_text = acme.report(run["id"], "md").text
    for text in (json_text, md_text):
        for shape in SECRET_SHAPES:
            assert not shape.search(text), shape.pattern
    assert json.loads(json_text)["redactions"] >= 4
    assert "REDACTED" in md_text


def test_markdown_injection_from_stored_strings_is_neutralised(acme: Acme) -> None:
    run = acme.run("s1-passrole-escalation")
    hostile = "[click](javascript:alert(1)) <script>x</script>\n## Fake heading\n| t |"
    with acme.world.database.session_factory() as db:
        finding = db.scalars(select(Finding).where(Finding.run_id == run["id"])).first()
        assert finding is not None
        finding.title = hostile
        db.commit()
    text = acme.report(run["id"], "md").text
    assert "<script>" not in text
    assert "](javascript" not in text
    assert "\n## Fake heading" not in text
    line = next(line for line in text.splitlines() if "click" in line)
    assert not re.search(r"(?<!\\)[\[\]()<>|#]", line.split(". ", 1)[1])


def test_compare_s1_to_s6_and_s1_to_s5_through_the_api(acme: Acme) -> None:
    s1, s6, s5 = (
        acme.run("s1-passrole-escalation"),
        acme.run("s6-remediated"),
        acme.run("s5-partial-coverage"),
    )
    fixed = acme.owner.get(f"{acme.base}/runs/{s6['id']}/compare?base={s1['id']}").json()
    assert "Different data sources: s1-passrole-escalation and s6-remediated." in fixed["warnings"]
    resolved = {f["rule_id"] for f in fixed["findings"]["resolved"]}
    assert "CS-IAM-002" in resolved
    assert fixed["counts"]["paths"]["resolved"] >= 1
    lost = acme.owner.get(f"{acme.base}/runs/{s5['id']}/compare?base={s1['id']}").json()
    assert ("CS-S3-001", "customer-exports") in {
        (i["rule_id"], i["subject"]) for i in lost["findings"]["not_reassessed"]
    }
    assert lost["findings"]["resolved"] == []
    # The report can carry the comparison.
    report = acme.report(s6["id"], compare_to=s1["id"]).json()
    assert report["comparison"]["counts"] == fixed["counts"]
    md = acme.report(s6["id"], "md", compare_to=s1["id"]).text
    assert "## Comparison with run" in md


def test_compare_refuses_unusable_pairs(acme: Acme, world: World) -> None:
    run = acme.run("s1-passrole-escalation")
    same = acme.owner.get(f"{acme.base}/runs/{run['id']}/compare?base={run['id']}")
    assert same.status_code == 422
    other = world.actor("mallory")
    globex = world.workspace("globex", other.user)
    foreign = world.fixture_run(other, globex.id, "s1-passrole-escalation")
    resp = acme.owner.get(f"{acme.base}/runs/{run['id']}/compare?base={foreign['id']}")
    assert resp.status_code == 404  # another workspace's run does not exist here
    resp = acme.report(run["id"], compare_to=foreign["id"])
    assert resp.status_code == 404
