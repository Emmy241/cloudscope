"""Negative-authorization matrix: every workspace-scoped route x every kind of caller.

Expected behaviour:
* anonymous                                  -> 401
* not a member (incl. owners of other workspaces) -> 404, indistinguishable from a missing ID
* member whose role lacks the route's permission -> 403
* member whose role grants it                  -> success (the guard does not over-deny)

Add every new workspace-scoped route to ROUTES. ``test_every_workspace_route_is_in_matrix`` fails
if one is missed. The matrix grows with every milestone.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from typing import Any

import httpx
import pytest

from app.models import Permission, WorkspaceRole
from tests.integration.conftest import Actor, World

pytestmark = pytest.mark.integration


@dataclass(frozen=True)
class Route:
    method: str
    path: str  # {t} workspace {m} member {a} account {r} run {i} item {f} finding {p} path
    permission: Permission
    ok_status: int
    body: dict[str, Any] | None = None


ROUTES = [
    Route("GET", "/api/workspaces/{t}", Permission.WORKSPACE_READ, 200),
    Route("GET", "/api/workspaces/{t}/members", Permission.WORKSPACE_READ, 200),
    Route(
        "POST",
        "/api/workspaces/{t}/members",
        Permission.MEMBERS_MANAGE,
        201,
        {"email": "newcomer@test.cloudscope.local", "role": "viewer"},
    ),
    Route(
        "PATCH",
        "/api/workspaces/{t}/members/{m}",
        Permission.MEMBERS_MANAGE,
        200,
        {"role": "analyst"},
    ),
    Route("POST", "/api/workspaces/{t}/members/{m}/delete-preview", Permission.MEMBERS_MANAGE, 200),
    # Authorised callers reach the confirm check with a forged token: 409 ("preview again")
    # proves the permission check passed, and nothing is removed.
    Route(
        "DELETE",
        "/api/workspaces/{t}/members/{m}",
        Permission.MEMBERS_MANAGE,
        409,
        {"confirm_token": "9999999999." + "0" * 64, "confirm": "target@test.cloudscope.local"},
    ),
    Route("GET", "/api/workspaces/{t}/audit", Permission.AUDIT_READ, 200),
    # --- M2: scenarios, bundles, accounts, preflight, runs, inventory ---
    Route("GET", "/api/workspaces/{t}/scenarios", Permission.WORKSPACE_READ, 200),
    Route("GET", "/api/workspaces/{t}/fixture-bundles", Permission.WORKSPACE_READ, 200),
    # Authorised callers reach the bundle validator, which rejects `{}`: 422.
    Route("POST", "/api/workspaces/{t}/fixture-bundles", Permission.ANALYSIS_RUN, 422, {}),
    Route("GET", "/api/workspaces/{t}/accounts", Permission.WORKSPACE_READ, 200),
    # The label already exists: 409 proves the permission check passed, nothing is created.
    Route(
        "POST",
        "/api/workspaces/{t}/accounts",
        Permission.ANALYSIS_RUN,
        409,
        {"label": "matrix-account", "scenario_key": "s1-passrole-escalation"},
    ),
    Route("GET", "/api/workspaces/{t}/accounts/{a}", Permission.WORKSPACE_READ, 200),
    Route("POST", "/api/workspaces/{t}/accounts/{a}/preflight", Permission.ANALYSIS_RUN, 200),
    # A wrong typed account ID: 422, and no run is queued.
    Route(
        "POST",
        "/api/workspaces/{t}/accounts/{a}/runs",
        Permission.ANALYSIS_RUN,
        422,
        {"confirm_account_id": "000000000000"},
    ),
    Route("POST", "/api/workspaces/{t}/accounts/{a}/delete-preview", Permission.DATA_DELETE, 200),
    Route(
        "DELETE",
        "/api/workspaces/{t}/accounts/{a}",
        Permission.DATA_DELETE,
        409,
        {"confirm_token": "9999999999." + "0" * 64, "confirm": "111122223333"},
    ),
    Route("GET", "/api/workspaces/{t}/runs", Permission.WORKSPACE_READ, 200),
    Route("GET", "/api/workspaces/{t}/runs/{r}", Permission.WORKSPACE_READ, 200),
    Route("GET", "/api/workspaces/{t}/runs/{r}/inventory", Permission.WORKSPACE_READ, 200),
    Route("GET", "/api/workspaces/{t}/runs/{r}/inventory/{i}", Permission.WORKSPACE_READ, 200),
    # --- M4: findings, rule results, rule pack ---
    Route("GET", "/api/workspaces/{t}/runs/{r}/findings", Permission.WORKSPACE_READ, 200),
    Route("GET", "/api/workspaces/{t}/runs/{r}/findings/{f}", Permission.WORKSPACE_READ, 200),
    Route("GET", "/api/workspaces/{t}/runs/{r}/rule-results", Permission.WORKSPACE_READ, 200),
    Route("GET", "/api/workspaces/{t}/rules", Permission.WORKSPACE_READ, 200),
    # --- M5: attack paths ---
    Route("GET", "/api/workspaces/{t}/runs/{r}/attack-paths", Permission.WORKSPACE_READ, 200),
    Route("GET", "/api/workspaces/{t}/runs/{r}/attack-paths/{p}", Permission.WORKSPACE_READ, 200),
    # --- M6: comparison and reports ---
    # Comparing a run with itself: 422 proves the permission check passed.
    Route("GET", "/api/workspaces/{t}/runs/{r}/compare?base={r}", Permission.WORKSPACE_READ, 422),
    Route("GET", "/api/workspaces/{t}/runs/{r}/report?format=md", Permission.WORKSPACE_READ, 200),
]

SNAPSHOT_SUFFIXES = ("", "/members", "/accounts", "/runs", "/fixture-bundles")
MEMBER_ROLES = [role.value for role in WorkspaceRole]
CALLERS = ["anonymous", "outsider", "other_workspace_owner", *MEMBER_ROLES]


@dataclass
class Scenario:
    members: dict[str, Actor]
    outsider: Actor
    other_owner: Actor
    workspace_id: str
    target_member_id: str
    world: World
    account_id: str = ""
    run_id: str = ""
    item_id: str = ""
    finding_id: str = ""
    path_id: str = ""


@pytest.fixture
def scenario(world: World) -> Scenario:
    members = {role: world.actor(role) for role in MEMBER_ROLES}
    outsider, other_owner = world.actor("outsider"), world.actor("otherowner")
    world.user("newcomer")
    target = world.user("target")
    workspace = world.workspace("acme", members["owner"].user)
    for role in (WorkspaceRole.VIEWER, WorkspaceRole.ANALYST):
        world.add_member(workspace, members[role.value].user, role)
    world.add_member(workspace, target, WorkspaceRole.VIEWER)
    world.workspace("globex", other_owner.user)
    run = world.fixture_run(
        members["owner"], workspace.id, "s1-passrole-escalation", "matrix-account"
    )
    base = f"/api/workspaces/{workspace.id}"
    items = members["owner"].get(f"{base}/runs/{run['id']}/inventory").json()["items"]
    found = members["owner"].get(f"{base}/runs/{run['id']}/findings").json()["items"]
    paths = members["owner"].get(f"{base}/runs/{run['id']}/attack-paths").json()["items"]
    return Scenario(
        members,
        outsider,
        other_owner,
        str(workspace.id),
        str(target.id),
        world,
        account_id=run["account_id"],
        run_id=run["id"],
        item_id=items[0]["id"],
        finding_id=found[0]["id"],
        path_id=paths[0]["id"],
    )


def _call(
    s: Scenario, caller: str, route: Route, workspace_id: str | None = None
) -> httpx.Response:
    path = route.path.format(
        t=workspace_id or s.workspace_id,
        m=s.target_member_id,
        a=s.account_id,
        r=s.run_id,
        i=s.item_id,
        f=s.finding_id,
        p=s.path_id,
    )
    kwargs: dict[str, Any] = {"json": route.body, "headers": {}}
    if caller == "anonymous":
        resp: httpx.Response = s.world.client().request(route.method, path, **kwargs)
        return resp
    actor = {"outsider": s.outsider, "other_workspace_owner": s.other_owner, **s.members}[caller]
    kwargs["headers"] = actor.headers()
    resp = actor.client.request(route.method, path, **kwargs)
    return resp


def _expected(caller: str, route: Route) -> int:
    if caller == "anonymous":
        return 401
    if caller in ("outsider", "other_workspace_owner"):
        return 404
    return route.ok_status if WorkspaceRole(caller).can(route.permission) else 403


@pytest.mark.parametrize("caller", CALLERS)
@pytest.mark.parametrize("route", ROUTES, ids=lambda r: f"{r.method} {r.path}")
def test_authorization_matrix(scenario: Scenario, route: Route, caller: str) -> None:
    resp = _call(scenario, caller, route)
    assert resp.status_code == _expected(caller, route), resp.text


@pytest.mark.parametrize("route", ROUTES, ids=lambda r: f"{r.method} {r.path}")
def test_non_member_cannot_distinguish_existing_from_missing(
    scenario: Scenario, route: Route
) -> None:
    real = _call(scenario, "outsider", route)
    missing = _call(scenario, "outsider", route, workspace_id=str(uuid.uuid4()))
    assert real.status_code == missing.status_code == 404
    assert real.json() == missing.json()


@pytest.mark.parametrize("route", ROUTES, ids=lambda r: f"{r.method} {r.path}")
def test_denied_requests_do_not_mutate(scenario: Scenario, route: Route) -> None:
    owner = scenario.members["owner"]
    base = f"/api/workspaces/{scenario.workspace_id}"
    snapshot = [owner.get(base + suffix).json() for suffix in SNAPSHOT_SUFFIXES]
    for caller in CALLERS:
        if _expected(caller, route) >= 400:
            _call(scenario, caller, route)
    assert [owner.get(base + suffix).json() for suffix in SNAPSHOT_SUFFIXES] == snapshot


def test_list_shows_only_member_workspaces(scenario: Scenario) -> None:
    assert scenario.outsider.get("/api/workspaces").json() == []
    other_view = {t["slug"] for t in scenario.other_owner.get("/api/workspaces").json()}
    assert other_view == {"globex"}
    viewer_view = scenario.members["viewer"].get("/api/workspaces").json()
    assert [(t["slug"], t["my_role"]) for t in viewer_view] == [("acme", "viewer")]


def test_removed_member_loses_access_immediately(scenario: Scenario) -> None:
    viewer = scenario.members["viewer"]
    path = f"/api/workspaces/{scenario.workspace_id}"
    assert viewer.get(path).status_code == 200
    resp = scenario.members["owner"].remove_member(f"{path}/members/{viewer.id}")
    assert resp.status_code == 204
    assert viewer.get(path).status_code == 404


def test_every_workspace_route_is_in_matrix(scenario: Scenario) -> None:
    covered = {
        (
            r.method,
            r.path.split("?")[0]
            .replace("{t}", "{workspace_id}")
            .replace("{m}", "{user_id}")
            .replace("{a}", "{account_id}")
            .replace("{r}", "{run_id}")
            .replace("{i}", "{item_id}")
            .replace("{f}", "{finding_id}")
            .replace("{p}", "{path_id}"),
        )
        for r in ROUTES
    }
    # The OpenAPI schema lists every mounted operation regardless of router nesting.
    actual = {
        (method.upper(), path)
        for path, operations in scenario.world.app.openapi()["paths"].items()
        if "{workspace_id}" in path
        for method in operations
    }
    assert actual, "no workspace-scoped routes discovered; route discovery is broken"
    assert actual == covered, (
        f"missing from matrix: {actual - covered}; stale in matrix: {covered - actual}"
    )


def test_every_route_requires_authentication(scenario: Scenario) -> None:
    """Outside the workspace matrix: only the probes and login may be called anonymously.
    /api/capabilities reveals only that CloudScope is read-only and whether AWS mode is on."""
    public = {
        ("GET", "/api/healthz"),
        ("GET", "/api/readyz"),
        ("GET", "/api/capabilities"),
        ("POST", "/api/auth/login"),
    }
    anon = scenario.world.client()
    for path, operations in scenario.world.app.openapi()["paths"].items():
        for method in operations:
            if (method.upper(), path) in public:
                continue
            concrete = re.sub("[{][a-z_]+[}]", lambda _: str(uuid.uuid4()), path)
            resp = anon.request(method.upper(), concrete, json={})
            assert resp.status_code == 401, f"{method.upper()} {path} -> {resp.status_code}"
