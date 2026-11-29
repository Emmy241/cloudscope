"""Attack-path graph and search (PLAN M5 exit tests): provenance on every edge, bounds,
admin dominance, group denies, and a generated 2,000-principal account under 10 s."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from app.collector.collect import collect
from app.collector.fixture.api import FixtureCloudApi
from app.collector.fixture.bundle import validate_bytes
from app.domain.graph.build import (
    ADMIN,
    INFERRED_KINDS,
    OBSERVED_KINDS,
    Graph,
    build_graph,
)
from app.domain.graph.paths import MAX_DEPTH, find_paths, summary
from app.domain.inventory.normalise import key_hasher, normalise
from app.domain.rules.base import InventoryView, Item
from app.domain.rules.pack import run_pack, view_from_collection
from tests.unit.test_rules import (
    ADMIN as ADMIN_POLICY,
)
from tests.unit.test_rules import (
    account_bpa,
    allow,
    bucket,
    deny,
    doc,
    group,
    key,
    managed,
    role,
    trust,
    user,
    view,
)

SCENARIOS = Path(__file__).parents[2] / "fixtures" / "scenarios"
NAMES = sorted(p.name for p in SCENARIOS.iterdir() if p.is_dir())


def _graph(v: InventoryView) -> Graph:
    return build_graph(v, run_pack(v))


def _scenario(name: str) -> Graph:
    bundle = validate_bytes((SCENARIOS / name / "bundle.json").read_bytes())
    collection = collect(FixtureCloudApi(bundle), lambda: bundle.collected_at)
    v = view_from_collection(collection, normalise(collection, key_hasher("x" * 40)))
    return _graph(v)


def _paths(g: Graph) -> list[str]:
    return [summary(g, p) for p in find_paths(g).paths]


# --- provenance ------------------------------------------------------------------------------


@pytest.mark.parametrize("name", NAMES)
def test_observed_edges_have_source_operation(name: str) -> None:
    g = _scenario(name)
    observed = [e for e in g.edges if e.provenance == "observed"]
    assert observed
    for edge in observed:
        assert edge.kind in OBSERVED_KINDS
        assert edge.rule_id is None and edge.assumptions == []
        assert edge.evidence, edge
        for ref in edge.evidence:
            assert ref["source_operation"] and ref["item"] and ref["pointer"]
            assert ref["collected_at"]


@pytest.mark.parametrize("name", NAMES)
def test_inferred_edges_have_rule_and_assumptions(name: str) -> None:
    g = _scenario(name)
    inferred = [e for e in g.edges if e.provenance == "inferred"]
    assert inferred
    for edge in inferred:
        assert edge.kind in INFERRED_KINDS
        assert edge.rule_id, edge
        assert edge.assumptions, edge
        assert edge.evidence and all(ref["source_operation"] for ref in edge.evidence), edge
        assert edge.confidence in ("low", "medium", "high")


def test_every_step_has_text_and_path_confidence_is_the_minimum() -> None:
    g = _scenario("s1-passrole-escalation")
    order = {"low": 0, "medium": 1, "high": 2}
    for path in find_paths(g).paths:
        assert all(step["text"].endswith(".") for step in path.steps)
        floor = min((e.confidence for e in path.edges), key=order.__getitem__)
        assert order[path.confidence] <= order[floor]


# --- semantics -------------------------------------------------------------------------------


def test_admin_dominates_so_admin_principals_only_reach_account_admin() -> None:
    v = view(
        managed(ADMIN_POLICY, doc(allow("*"))),
        user("root-ish", attached=[ADMIN_POLICY]),
        key("root-ish"),
        bucket("secrets", sensitive=True),
        account_bpa({}),
    )
    paths = _paths(_graph(v))
    assert paths == ["root-ish → ADMIN_EQUIVALENT → Account administrator (111122223333)"]


def test_group_admin_cancelled_by_a_members_own_deny_is_not_a_path() -> None:
    v = view(
        group("admins", {"everything": doc(allow("*"))}),
        user("blocked", groups=["admins"], inline={"guard": doc(deny("iam:*"), deny("sts:*"))}),
        key("blocked"),
        user("open", groups=["admins"]),
        key("open"),
    )
    paths = _paths(_graph(v))
    assert (
        "open → MEMBER_OF → admins → ADMIN_EQUIVALENT → Account administrator (111122223333)"
        in paths
    )
    assert not any(p.startswith("blocked") for p in paths)


def test_user_without_active_key_is_an_assumed_entry_capped_at_medium() -> None:
    v = view(managed(ADMIN_POLICY, doc(allow("*"))), user("quiet", attached=[ADMIN_POLICY]))
    (path,) = find_paths(_graph(v)).paths
    assert path.entry_basis.startswith("assumed console sign-in")
    assert path.confidence == "medium"


def test_within_account_assume_role_needs_identity_permission_and_trust() -> None:
    admin_role = role(
        "breakglass", trust({"AWS": "arn:aws:iam::111122223333:root"}), [ADMIN_POLICY]
    )
    v = view(
        managed(ADMIN_POLICY, doc(allow("*"))),
        admin_role,
        user(
            "allowed",
            inline={"p": doc(allow("sts:AssumeRole", "arn:aws:iam::111122223333:role/*"))},
        ),
        key("allowed"),
        user("no-permission"),
        key("no-permission"),
    )
    g = _graph(v)
    paths = _paths(g)
    assert (
        "allowed → CAN_ASSUME → breakglass → ADMIN_EQUIVALENT → "
        "Account administrator (111122223333)"
    ) in paths
    assert not any(p.startswith("no-permission") for p in paths)
    edge = next(e for e in g.edges if e.kind == "CAN_ASSUME")
    assert edge.rule_id == "evaluator"
    assert any(ref["pointer"] == "/trust_policy/Statement/0" for ref in edge.evidence)


def test_trust_conditions_lower_within_account_assume_confidence() -> None:
    conditional = trust(
        {"AWS": "arn:aws:iam::111122223333:root"}, {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
    )
    v = view(
        managed(ADMIN_POLICY, doc(allow("*"))),
        role("mfa-admin", conditional, [ADMIN_POLICY]),
        user("u", inline={"p": doc(allow("sts:AssumeRole"))}),
        key("u"),
    )
    edge = next(e for e in _graph(v).edges if e.kind == "CAN_ASSUME")
    assert edge.confidence == "medium"
    assert any("aws:MultiFactorAuthPresent" in a for a in edge.assumptions)


def test_mitigated_external_trust_is_not_a_path() -> None:
    v = view(
        role(
            "vendor",
            trust(
                {"AWS": "arn:aws:iam::444455556666:root"}, {"StringEquals": {"sts:ExternalId": "x"}}
            ),
            inline={"read": doc(allow("s3:GetObject", "arn:aws:s3:::exports/*"))},
        ),
        bucket("exports", sensitive=True),
    )
    g = _graph(v)
    assert not any(e.kind == "CAN_ASSUME" for e in g.edges)
    assert any(e.kind == "TRUSTS" for e in g.edges)  # still observed
    assert _paths(g) == []


def test_structural_edges_are_never_walked() -> None:
    g = _scenario("s1-passrole-escalation")
    for path in find_paths(g).paths:
        assert all(e.kind not in ("HAS_POLICY", "TRUSTS", "BUCKET_GRANTS") for e in path.edges)


# --- bounds ----------------------------------------------------------------------------------


def _chain(length: int) -> InventoryView:
    """user -> r0 -> r1 -> ... -> r{length-1} (admin), each hop a within-account assume."""
    items: list[Item | list[Item]] = [managed(ADMIN_POLICY, doc(allow("*"))), key("start")]
    items.append(
        user(
            "start", inline={"p": doc(allow("sts:AssumeRole", "arn:aws:iam::111122223333:role/r0"))}
        )
    )
    for i in range(length):
        nxt = f"arn:aws:iam::111122223333:role/r{i + 1}"
        trusted = (
            "arn:aws:iam::111122223333:user/start"
            if i == 0
            else f"arn:aws:iam::111122223333:role/r{i - 1}"
        )
        last = i == length - 1
        items.append(
            role(
                f"r{i}",
                trust({"AWS": trusted}),
                [ADMIN_POLICY] if last else [],
                {} if last else {"hop": doc(allow("sts:AssumeRole", nxt))},
            )
        )
    return view(*items)


def test_depth_bound_stops_long_chains() -> None:
    within = find_paths(_graph(_chain(MAX_DEPTH - 1)))
    assert len(within.paths) == 1 and len(within.paths[0].edges) == MAX_DEPTH
    beyond = find_paths(_graph(_chain(MAX_DEPTH)))
    assert beyond.paths == []


def _many(principals: int, buckets: int = 3) -> InventoryView:
    items: list[Item | list[Item]] = [
        managed(ADMIN_POLICY, doc(allow("*"))),
        group("readers", {"read": doc(allow("s3:GetObject"))}),
        account_bpa({}),
    ]
    items += [bucket(f"data-{b}", sensitive=True) for b in range(buckets)]
    for i in range(principals // 2):
        items.append(
            user(
                f"u{i}",
                groups=["readers"] if i % 3 else [],
                inline={"p": doc(allow("sts:AssumeRole"))},
            )
        )
        if i % 2:
            items.append(key(f"u{i}"))
        items.append(
            role(
                f"r{i}",
                trust({"AWS": f"arn:aws:iam::111122223333:user/u{(i + 1) % (principals // 2)}"}),
                [ADMIN_POLICY] if i % 97 == 0 else [],
                {"read": doc(allow("s3:GetObject", "arn:aws:s3:::data-0/*"))},
            )
        )
    return view(*items)


def test_generated_2000_principal_account_stays_within_bounds_under_10s() -> None:
    v = _many(2000)
    started = time.perf_counter()
    g = _graph(v)
    result = find_paths(g)
    elapsed = time.perf_counter() - started
    assert elapsed < 10, elapsed
    assert len(result.paths) <= 50
    assert result.edges_visited <= 20_000
    assert result.stopped_by in ("max_paths", "max_edges")
    assert all(len(p.edges) <= MAX_DEPTH for p in result.paths)


def test_edge_bound_is_reported() -> None:
    result = find_paths(_graph(_many(400)), max_paths=10_000, max_edges=200)
    assert result.stopped_by == "max_edges" and result.edges_visited <= 200


def test_path_bound_is_reported() -> None:
    result = find_paths(_graph(_many(400)), max_paths=5)
    assert result.stopped_by == "max_paths" and len(result.paths) == 5


def test_results_are_deterministic() -> None:
    first = [p.fingerprint for p in find_paths(_scenario("s1-passrole-escalation")).paths]
    second = [p.fingerprint for p in find_paths(_scenario("s1-passrole-escalation")).paths]
    assert first == second and len(set(first)) == len(first)


def test_account_admin_is_always_a_target() -> None:
    assert ADMIN in _scenario("s6-remediated").targets
