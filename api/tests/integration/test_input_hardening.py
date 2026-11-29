"""Input hardening carried over from APIShield's fuzzing findings: NUL characters anywhere in a
request body are rejected with 422 (PostgreSQL text cannot store them)."""

from __future__ import annotations

import pytest

from tests.integration.conftest import World

pytestmark = pytest.mark.integration


def test_nul_in_login_is_422_not_500(world: World) -> None:
    resp = world.client().post(
        "/api/auth/login", json={"email": "a\u0000@test.cloudscope.local", "password": "x"}
    )
    assert resp.status_code == 422
    resp = world.client().post(
        "/api/auth/login", json={"email": "a@test.cloudscope.local", "password": "x\u0000"}
    )
    assert resp.status_code == 422


def test_nul_in_member_body_or_key_is_422(world: World) -> None:
    alice = world.actor("alice")
    workspace = world.workspace("acme", alice.user)
    url = f"/api/workspaces/{workspace.id}/members"
    assert alice.post(url, json={"email": "b\u0000@x.local", "role": "viewer"}).status_code == 422
    assert (
        alice.post(url, json={"email": "b@x.local", "role": "viewer", "k\u0000": 1}).status_code
        == 422
    )


@pytest.mark.parametrize("workspace_id", ["not-a-uuid", "1 OR 1=1", "%00"])
def test_malformed_workspace_id_is_422_without_detail_leak(world: World, workspace_id: str) -> None:
    alice = world.actor("alice")
    resp = alice.get(f"/api/workspaces/{workspace_id}")
    assert resp.status_code == 422
    assert "input" not in resp.json()["detail"][0]
