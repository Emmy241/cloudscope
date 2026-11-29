"""Golden scenarios (PLAN §1.9): each bundle, through the real collector and normaliser, must
produce exactly its committed expected.json. Bundles must also be current with the builder.

Regenerating is deliberate: `uv run python -m fixtures.build_scenarios --write`, then review
the diff of bundle.json and expected.json in the PR.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from app.collector.collect import collect, coverage
from app.collector.fixture.api import FixtureCloudApi
from app.collector.fixture.bundle import validate_bytes
from app.domain.graph.build import Graph, build_graph
from app.domain.graph.paths import find_paths
from app.domain.graph.paths import summary as path_summary
from app.domain.inventory.normalise import counts, key_hasher, normalise, secret_hits
from app.domain.rules.pack import (
    RULE_PACK_VERSION,
    pack_hash,
    run_pack,
    summary,
    view_from_collection,
)
from fixtures import build_scenarios

SCENARIOS = Path(__file__).parents[2] / "fixtures" / "scenarios"
NAMES = sorted(p.name for p in SCENARIOS.iterdir() if p.is_dir())


def _paths(graph: Graph) -> list[dict[str, Any]]:
    """Golden form of each path: node sequence, edge kinds, provenance, rule and step text."""
    result = find_paths(graph)
    assert result.stopped_by is None
    return [
        {
            "path": path_summary(graph, p),
            "entry_basis": p.entry_basis,
            "confidence": p.confidence,
            "steps": [
                [s["kind"], s["provenance"], s["rule_id"], s["confidence"], s["text"]]
                for s in p.steps
            ],
        }
        for p in result.paths
    ]


def _run(name: str) -> tuple[dict[str, Any], dict[str, Any]]:
    bundle = validate_bytes((SCENARIOS / name / "bundle.json").read_bytes())
    collection = collect(FixtureCloudApi(bundle), lambda: datetime(2026, 11, 29, tzinfo=UTC))
    items = normalise(collection, key_hasher("golden-" + "k" * 40))
    assert secret_hits(items) == []
    cov = coverage(collection)
    view = view_from_collection(collection, items, bundle.collected_at)
    results = run_pack(view)
    actual = {
        "scenario": name,
        "status": "completed" if cov["complete"] else "partial",
        "inventory": counts(items),
        "coverage": cov,
        "rule_pack": {"version": RULE_PACK_VERSION, "hash": pack_hash()},
        "rule_results": summary(results),
        "findings": sorted(
            (
                {
                    "rule_id": f.rule_id,
                    "severity": f.severity,
                    "confidence": f.confidence,
                    "principal_arn": f.principal_arn,
                    "resource_arn": f.resource_arn,
                    "title": f.title,
                }
                for r in results
                if (f := r.finding) is not None
            ),
            key=lambda f: (f["rule_id"], f["principal_arn"] or "", f["resource_arn"] or ""),
        ),
        "not_assessed": sorted(
            [r.rule_id, r.subject_key, r.reason] for r in results if r.outcome == "not_assessed"
        ),
        "attack_paths": _paths(build_graph(view, results)),
    }
    expected = json.loads((SCENARIOS / name / "expected.json").read_text(encoding="utf-8"))
    return actual, expected


def test_all_six_scenarios_exist() -> None:
    assert sorted(build_scenarios.SCENARIOS) == NAMES
    assert len(NAMES) == 6


def test_bundles_are_current_with_the_builder() -> None:
    assert build_scenarios.main([]) == 0


@pytest.mark.parametrize("name", NAMES)
def test_scenario_matches_its_golden_file(name: str) -> None:
    actual, expected = _run(name)
    assert actual == expected


def test_s5_is_partial_with_the_denied_and_throttled_calls_listed() -> None:
    actual, _ = _run("s5-partial-coverage")
    assert actual["status"] == "partial"
    gaps = {(g["operation"], g["outcome"], g["code"]) for g in actual["coverage"]["gaps"]}
    assert ("s3:GetBucketPolicy", "denied", "AccessDenied") in gaps
    assert ("cloudtrail:GetEventSelectors", "throttled", "Throttling") in gaps


def test_s5_marks_the_denied_bucket_data_as_unknown_not_absent() -> None:
    bundle = validate_bytes((SCENARIOS / "s5-partial-coverage" / "bundle.json").read_bytes())
    items = normalise(
        collect(FixtureCloudApi(bundle), lambda: datetime.now(UTC)), key_hasher("x" * 40)
    )
    bucket = next(i for i in items if i.kind == "bucket" and i.name == "customer-exports")
    assert bucket.attributes["policy"] is None
    assert bucket.attributes["policy_is_public"] is None  # unknown, not "not public"
    assert "s3:GetBucketPolicy" in bucket.attributes["gaps"]
    trail = next(i for i in items if i.kind == "trail")
    assert trail.attributes["management_events"] is None


S1_TO_S4_PATHS = {
    "s1-passrole-escalation": "dev-alice → CAN_PASS_ROLE_TO → ops-automation → "
    "ADMIN_EQUIVALENT → Account administrator (111122223333)",
    "s2-external-trust": "External account 444455556666 → CAN_ASSUME → vendor-sync → CAN_READ "
    "→ customer-exports",
    "s3-group-wildcard-stale-key": "ci-legacy → MEMBER_OF → legacy-admins → ADMIN_EQUIVALENT → "
    "Account administrator (111122223333)",
    "s4-public-bucket-no-trail": "Anyone (*) → PUBLIC_ACCESS → marketing-assets",
}


@pytest.mark.parametrize("name", sorted(S1_TO_S4_PATHS))
def test_each_scenario_produces_its_attack_path(name: str) -> None:
    actual, _ = _run(name)
    assert S1_TO_S4_PATHS[name] in [p["path"] for p in actual["attack_paths"]]


def test_s6_produces_none_of_the_s1_to_s4_paths() -> None:
    actual, _ = _run("s6-remediated")
    assert not set(S1_TO_S4_PATHS.values()) & {p["path"] for p in actual["attack_paths"]}


def test_sensitive_tag_is_the_only_tag_kept() -> None:
    bundle = validate_bytes((SCENARIOS / "s2-external-trust" / "bundle.json").read_bytes())
    items = normalise(
        collect(FixtureCloudApi(bundle), lambda: datetime.now(UTC)), key_hasher("x" * 40)
    )
    exports = next(i for i in items if i.kind == "bucket" and i.name == "customer-exports")
    assert exports.attributes["sensitive"] is True
    assert "team" not in json.dumps(exports.attributes) and "data" not in exports.attributes


def test_full_access_key_ids_are_never_in_inventory() -> None:
    for name in NAMES:
        raw = (SCENARIOS / name / "bundle.json").read_text(encoding="utf-8")
        bundle = validate_bytes(raw.encode())
        items = normalise(
            collect(FixtureCloudApi(bundle), lambda: datetime.now(UTC)), key_hasher("x" * 40)
        )
        text = json.dumps([[i.natural_key, i.name, i.attributes] for i in items])
        for key_id in ("AKIAOPSBOB111EXAMPLE", "AKIACILEGACY1EXAMPLE"):
            assert key_id not in text
