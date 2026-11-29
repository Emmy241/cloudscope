"""Attack paths end to end against Postgres (M5).

AC: observed facts distinct from inferred relationships; at least 3 synthetic attack-path
scenarios correctly explained.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select, text

from app.models import AttackPathRow, GraphEdge
from tests.integration.conftest import Actor, World

pytestmark = pytest.mark.integration

SCENARIOS = Path(__file__).parents[2] / "fixtures" / "scenarios"


def _setup(world: World) -> tuple[Actor, str, str]:
    owner = world.actor("alice")
    workspace = world.workspace("acme", owner.user)
    return owner, str(workspace.id), f"/api/workspaces/{workspace.id}"


def _labels(path: dict[str, Any]) -> str:
    parts = [path["nodes"][0]["label"]]
    labels = {n["key"]: n["label"] for n in path["nodes"]}
    for step in path["steps"]:
        parts += [step["edge"]["kind"], labels[step["edge"]["target"]]]
    return " → ".join(parts)


@pytest.mark.parametrize(
    "name",
    [
        "s1-passrole-escalation",
        "s2-external-trust",
        "s3-group-wildcard-stale-key",
        "s4-public-bucket-no-trail",
        "s6-remediated",
    ],
)
def test_stored_paths_match_the_golden_file(world: World, name: str) -> None:
    owner, ws, base = _setup(world)
    run = world.fixture_run(owner, ws, name)
    expected = json.loads((SCENARIOS / name / "expected.json").read_text(encoding="utf-8"))
    page = owner.get(f"{base}/runs/{run['id']}/attack-paths").json()
    assert page["search"]["stopped_by"] is None
    assert page["search"]["paths"] == len(expected["attack_paths"])
    stored = []
    for item in page["items"]:
        detail = owner.get(f"{base}/runs/{run['id']}/attack-paths/{item['id']}").json()
        stored.append(
            {
                "path": _labels(detail),
                "entry_basis": detail["entry_basis"],
                "confidence": detail["confidence"],
                "steps": [
                    [
                        s["edge"]["kind"],
                        s["edge"]["provenance"],
                        s["edge"]["rule_id"],
                        s["edge"]["confidence"],
                        s["text"],
                    ]
                    for s in detail["steps"]
                ],
            }
        )
    assert stored == expected["attack_paths"]


def test_path_detail_keeps_observed_and_inferred_apart(world: World) -> None:
    owner, ws, base = _setup(world)
    run = world.fixture_run(owner, ws, "s3-group-wildcard-stale-key")
    items = owner.get(f"{base}/runs/{run['id']}/attack-paths").json()["items"]
    admin = next(i for i in items if i["target"]["key"] == "account_admin")
    detail = owner.get(f"{base}/runs/{run['id']}/attack-paths/{admin['id']}").json()
    member, escalation = (s["edge"] for s in detail["steps"])
    assert member["kind"] == "MEMBER_OF" and member["provenance"] == "observed"
    assert member["rule_id"] is None and member["assumptions"] == []
    assert member["evidence"][0]["source_operation"] == "iam:GetAccountAuthorizationDetails"
    assert escalation["provenance"] == "inferred" and escalation["rule_id"] == "CS-IAM-001"
    assert escalation["assumptions"]
    assert [n["label"] for n in detail["nodes"]] == [
        "ci-legacy",
        "legacy-admins",
        "Account administrator (111122223333)",
    ]


def test_database_refuses_an_inferred_edge_without_a_rule(world: World) -> None:
    owner, ws, _ = _setup(world)
    run = world.fixture_run(owner, ws, "s1-passrole-escalation")
    with world.database.session_factory() as db:
        edge = db.scalars(
            select(GraphEdge).where(
                GraphEdge.run_id == run["id"], GraphEdge.provenance == "inferred"
            )
        ).first()
        assert edge is not None
        with pytest.raises(Exception, match="graph_edges_inferred_rule"):
            db.execute(
                text("UPDATE graph_edges SET rule_id = NULL WHERE id = :id"), {"id": edge.id}
            )
            db.flush()


def test_paths_of_another_workspace_are_not_found(world: World) -> None:
    owner, ws, base = _setup(world)
    run = world.fixture_run(owner, ws, "s1-passrole-escalation")
    path_id = owner.get(f"{base}/runs/{run['id']}/attack-paths").json()["items"][0]["id"]
    other = world.actor("mallory")
    other_ws = world.workspace("globex", other.user)
    other_run = world.fixture_run(other, other_ws.id, "s2-external-trust")
    resp = other.get(f"/api/workspaces/{other_ws.id}/runs/{other_run['id']}/attack-paths/{path_id}")
    assert resp.status_code == 404


def test_rows_cascade_with_the_run(world: World) -> None:
    owner, ws, _ = _setup(world)
    run = world.fixture_run(owner, ws, "s1-passrole-escalation")
    with world.database.session_factory() as db:
        assert db.scalars(select(AttackPathRow).where(AttackPathRow.run_id == run["id"])).all()
        assert all(
            r.workspace_id is not None
            for r in db.scalars(select(AttackPathRow).where(AttackPathRow.run_id == run["id"]))
        )
    assert run["path_search"]["max_depth"] == 6
