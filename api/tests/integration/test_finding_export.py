"""finding-exchange v1 export (M7): every document validates against the vendored contract
schema (`contracts/finding-exchange/v1/schema.json`, owned by ControlRoom), statuses follow
the re-test rule, and nothing sensitive leaves."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from sqlalchemy import select

from app.models import AuditEvent, Finding
from tests.integration.conftest import Actor, World

pytestmark = pytest.mark.integration

CONTRACT = Path(__file__).parents[3] / "contracts" / "finding-exchange" / "v1"
SCHEMA = json.loads((CONTRACT / "schema.json").read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA, format_checker=Draft202012Validator.FORMAT_CHECKER)
# The copy must stay identical to ControlRoom's (and AgentGuard's). Changing it is a contract
# change: update every copy and this digest together.
SCHEMA_SHA256 = "e7e56798d1a43619736827c9c57c587acebff43bf0623837b32cc1d98e44c676"


def valid(document: dict[str, Any]) -> dict[str, Any]:
    errors = [f"{list(e.absolute_path)}: {e.message}" for e in VALIDATOR.iter_errors(document)]
    assert errors == [], errors
    datetime.fromisoformat(document["source"]["generated_at"])
    return document


class Acme:
    def __init__(self, world: World) -> None:
        self.world = world
        self.owner: Actor = world.actor("alice")
        self.workspace = world.workspace("acme", self.owner.user)
        self.base = f"/api/workspaces/{self.workspace.id}"

    def run(self, scenario: str) -> dict[str, Any]:
        return self.world.fixture_run(self.owner, self.workspace.id, scenario)

    def export(self, run_id: str, compare_to: str | None = None) -> dict[str, Any]:
        query = "?format=finding-exchange-v1" + (f"&compare_to={compare_to}" if compare_to else "")
        resp = self.owner.get(f"{self.base}/runs/{run_id}/report{query}")
        assert resp.status_code == 200, resp.text
        assert resp.headers["content-disposition"].startswith("attachment;")
        assert resp.headers["content-disposition"].endswith('-findings.json"')
        assert resp.headers["content-security-policy"].startswith("default-src 'none'")
        return valid(resp.json())


@pytest.fixture
def acme(world: World) -> Acme:
    return Acme(world)


def test_the_vendored_schema_is_the_contract_and_valid_2020_12() -> None:
    raw = (CONTRACT / "schema.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == SCHEMA_SHA256
    Draft202012Validator.check_schema(SCHEMA)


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
def test_every_scenario_exports_a_valid_document(acme: Acme, name: str) -> None:
    run = acme.run(name)
    doc = acme.export(run["id"])
    source = doc["source"]
    assert source["tool"] == "cloudscope" and source["is_demo"] is True
    assert source["scope"]["details"]["aws_account_id"] == "111122223333"
    expected = json.loads(
        (Path(__file__).parents[2] / "fixtures" / "scenarios" / name / "expected.json").read_text(
            encoding="utf-8"
        )
    )
    assert len(doc["findings"]) == len(expected["findings"])
    assert all(f["status"] == "open" for f in doc["findings"])
    outcomes = {"finding": 0, "passed": 0, "skipped": 0, "error": 0}
    for counts in expected["rule_results"].values():
        for outcome, n in counts.items():
            outcomes[{"not_assessed": "skipped"}.get(outcome, outcome)] += n
    assert doc["coverage"]["by_outcome"] == {k: v for k, v in outcomes.items() if v}
    assert doc["coverage"]["tests_total"] == sum(outcomes.values())


def test_observed_and_inference_are_separate_and_keys_are_fingerprints(acme: Acme) -> None:
    run = acme.run("s1-passrole-escalation")
    doc = acme.export(run["id"])
    escalation = next(f for f in doc["findings"] if f["rule_id"] == "CS-IAM-002")
    assert "iam:GetAccountAuthorizationDetails" in escalation["observed"]
    assert "Assumes:" not in escalation["observed"]
    assert "Assumes:" in escalation["inference"]
    assert escalation["asset_hint"]["type"] == "iam_principal"
    assert escalation["framework_hints"] == ["NIST-CSF:PR.AA-05"]
    with acme.world.database.session_factory() as db:
        fingerprints = set(
            db.scalars(select(Finding.fingerprint).where(Finding.run_id == run["id"]))
        )
    assert {f["key"] for f in doc["findings"]} == {f"CS|{fp}" for fp in fingerprints}


def test_comparison_resolves_only_what_was_retested(acme: Acme) -> None:
    s1, s6, s5 = (
        acme.run("s1-passrole-escalation"),
        acme.run("s6-remediated"),
        acme.run("s5-partial-coverage"),
    )
    fixed = acme.export(s6["id"], compare_to=s1["id"])
    resolved = [f for f in fixed["findings"] if f["status"] == "resolved"]
    assert [f["rule_id"] for f in resolved] == ["CS-IAM-002"]
    assert fixed["source"]["scope"]["details"]["compared_with_run"] == s1["number"]
    # s1 -> s5: nothing is resolved; the lost coverage was on checks that had passed, so no
    # finding key is closed or reopened.
    lost = acme.export(s5["id"], compare_to=s1["id"])
    assert all(f["status"] == "open" for f in lost["findings"])


def test_hostile_and_secret_shaped_stored_text_is_sanitised(acme: Acme) -> None:
    run = acme.run("s1-passrole-escalation")
    with acme.world.database.session_factory() as db:
        finding = db.scalars(select(Finding).where(Finding.run_id == run["id"])).first()
        assert finding is not None
        finding.title = "<script>x</script>\x07 AKIA" + "CANARYKEY0000EXA"
        finding.remediation = "x" * 10_000
        db.commit()
    doc = acme.export(run["id"])
    text = json.dumps(doc)
    assert not re.search(r"(?<![A-Z0-9])AKIA[A-Z0-9]{16}(?![A-Z0-9])", text)
    hostile = next(f for f in doc["findings"] if "script" in f["title"])
    assert "<" not in hostile["title"] and "\x07" not in hostile["title"]
    assert len(hostile["remediation"]) <= 4000


def test_export_is_audited_with_its_format(acme: Acme) -> None:
    run = acme.run("s1-passrole-escalation")
    acme.export(run["id"])
    with acme.world.database.session_factory() as db:
        event = db.scalars(
            select(AuditEvent).where(
                AuditEvent.action == "report.exported",
                AuditEvent.resource_id == str(run["id"]),
            )
        ).one()
    assert event.details["format"] == "finding-exchange-v1"
