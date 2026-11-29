"""Workspaces and memberships: listing, role changes, last-owner protection, no self-service."""

from __future__ import annotations

import pytest

from app.models import WorkspaceRole
from tests.integration.conftest import World

pytestmark = pytest.mark.integration


def test_workspace_detail_reports_role_and_permissions(world: World) -> None:
    alice = world.actor("alice")
    workspace = world.workspace("acme", alice.user)
    body = alice.get(f"/api/workspaces/{workspace.id}").json()
    assert body["my_role"] == "owner"
    assert "members.manage" in body["my_permissions"]


def test_permissions_listed_match_role(world: World) -> None:
    alice, bob = world.actor("alice"), world.actor("bob")
    workspace = world.workspace("acme", alice.user)
    world.add_member(workspace, bob.user, WorkspaceRole.ANALYST)
    body = bob.get(f"/api/workspaces/{workspace.id}").json()
    assert body["my_permissions"] == ["analysis.run", "workspace.read"]


def test_no_api_route_creates_workspaces(world: World) -> None:
    alice = world.actor("alice")
    resp = alice.post("/api/workspaces", json={"name": "Mine", "slug": "mine"})
    assert resp.status_code == 405


def test_add_change_and_remove_member(world: World) -> None:
    alice, bob = world.actor("alice"), world.user("bob")
    workspace = world.workspace("acme", alice.user)
    base = f"/api/workspaces/{workspace.id}/members"
    added = alice.post(base, json={"email": bob.email, "role": "viewer"})
    assert added.status_code == 201
    assert added.json()["role"] == "viewer"
    assert alice.post(base, json={"email": bob.email, "role": "viewer"}).status_code == 409
    changed = alice.patch(f"{base}/{bob.id}", json={"role": "analyst"})
    assert changed.json()["role"] == "analyst"
    assert alice.remove_member(f"{base}/{bob.id}").status_code == 204
    assert {m["email"] for m in alice.get(base).json()} == {alice.user.email}


def test_add_unknown_or_inactive_user_is_404(world: World) -> None:
    alice = world.actor("alice")
    world.user("dormant", active=False)
    workspace = world.workspace("acme", alice.user)
    base = f"/api/workspaces/{workspace.id}/members"
    for email in ("nobody@test.cloudscope.local", "dormant@test.cloudscope.local"):
        assert alice.post(base, json={"email": email, "role": "viewer"}).status_code == 404


@pytest.mark.parametrize("action", ["demote", "remove"])
def test_last_owner_cannot_be_removed_or_demoted(world: World, action: str) -> None:
    alice = world.actor("alice")
    workspace = world.workspace("acme", alice.user)
    url = f"/api/workspaces/{workspace.id}/members/{alice.id}"
    resp = (
        alice.patch(url, json={"role": "viewer"})
        if action == "demote"
        else alice.remove_member(url)
    )
    assert resp.status_code == 409
    assert alice.get(f"/api/workspaces/{workspace.id}").json()["my_role"] == "owner"


def test_second_owner_allows_demotion(world: World) -> None:
    alice, bob = world.actor("alice"), world.actor("bob")
    workspace = world.workspace("acme", alice.user)
    world.add_member(workspace, bob.user, WorkspaceRole.OWNER)
    resp = alice.patch(
        f"/api/workspaces/{workspace.id}/members/{alice.id}", json={"role": "viewer"}
    )
    assert resp.status_code == 200


def test_role_change_applies_on_next_request(world: World) -> None:
    alice, bob = world.actor("alice"), world.actor("bob")
    workspace = world.workspace("acme", alice.user)
    world.add_member(workspace, bob.user, WorkspaceRole.OWNER)
    assert bob.get(f"/api/workspaces/{workspace.id}/audit").status_code == 200
    alice.patch(f"/api/workspaces/{workspace.id}/members/{bob.id}", json={"role": "viewer"})
    assert bob.get(f"/api/workspaces/{workspace.id}/audit").status_code == 403


@pytest.mark.parametrize("field", ["workspace_id", "user_id", "is_admin"])
def test_member_add_rejects_smuggled_fields(world: World, field: str) -> None:
    alice, bob = world.actor("alice"), world.user("bob")
    workspace = world.workspace("acme", alice.user)
    resp = alice.post(
        f"/api/workspaces/{workspace.id}/members",
        json={"email": bob.email, "role": "viewer", field: "x"},
    )
    assert resp.status_code == 422


def test_unknown_role_rejected(world: World) -> None:
    alice, bob = world.actor("alice"), world.user("bob")
    workspace = world.workspace("acme", alice.user)
    resp = alice.post(
        f"/api/workspaces/{workspace.id}/members", json={"email": bob.email, "role": "superadmin"}
    )
    assert resp.status_code == 422
