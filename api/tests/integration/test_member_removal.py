"""Member removal through the destructive-action protocol (ADR-009): preview changes nothing,
confirm needs a token bound to the previewing owner, the member and the impact, plus the typed
email; refusals remove nothing; the deletion and its audit row land together."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select

from app.models import AuditEvent, WorkspaceMember, WorkspaceRole
from app.security import confirm_tokens
from tests.integration.conftest import Actor, World

pytestmark = pytest.mark.integration


class Setup:
    def __init__(self, world: World) -> None:
        self.world = world
        self.alice = world.actor("alice")  # owner
        self.carol = world.actor("carol")  # second owner
        self.bob = world.actor("bob")  # the member being removed
        self.erin = world.actor("erin")  # another member
        self.workspace = world.workspace("acme", self.alice.user)
        world.add_member(self.workspace, self.carol.user, WorkspaceRole.OWNER)
        world.add_member(self.workspace, self.bob.user, WorkspaceRole.VIEWER)
        world.add_member(self.workspace, self.erin.user, WorkspaceRole.VIEWER)
        self.base = f"/api/workspaces/{self.workspace.id}/members"

    def url(self, actor: Actor) -> str:
        return f"{self.base}/{actor.id}"

    def preview(self, by: Actor, target: Actor) -> dict[str, Any]:
        resp = by.post(f"{self.url(target)}/delete-preview")
        assert resp.status_code == 200, resp.text
        body: dict[str, Any] = resp.json()
        return body

    def confirm(self, by: Actor, target: Actor, token: str, typed: str) -> int:
        resp = by.delete(self.url(target), json={"confirm_token": token, "confirm": typed})
        return resp.status_code

    def is_member(self, actor: Actor) -> bool:
        with self.world.database.session_factory() as db:
            row = db.scalar(
                select(WorkspaceMember).where(
                    WorkspaceMember.workspace_id == self.workspace.id,
                    WorkspaceMember.user_id == actor.id,
                )
            )
        return row is not None

    def actions(self) -> list[str]:
        with self.world.database.session_factory() as db:
            return list(
                db.scalars(
                    select(AuditEvent.action)
                    .where(AuditEvent.workspace_id == self.workspace.id)
                    .order_by(AuditEvent.occurred_at)
                )
            )


@pytest.fixture
def s(world: World) -> Setup:
    return Setup(world)


def test_preview_changes_nothing_and_shows_the_impact(s: Setup) -> None:
    body = s.preview(s.alice, s.bob)
    assert body["impact"] == {
        "workspace": str(s.workspace.id),
        "user": str(s.bob.id),
        "email": s.bob.user.email,
        "role": "viewer",
        "memberships_removed": 1,
    }
    assert body["confirm_with"] == s.bob.user.email
    expires = datetime.fromisoformat(body["expires_at"])
    assert timedelta(minutes=4) < expires - datetime.now(UTC) <= timedelta(minutes=5)
    assert s.is_member(s.bob)
    assert s.actions()[-1] == "member.delete_previewed"


def test_confirm_removes_the_member_and_audits_it(s: Setup) -> None:
    body = s.preview(s.alice, s.bob)
    assert s.confirm(s.alice, s.bob, body["confirm_token"], s.bob.user.email.upper()) == 204
    assert not s.is_member(s.bob)
    assert s.actions()[-2:] == ["member.delete_previewed", "member.remove"]
    assert s.bob.get(f"/api/workspaces/{s.workspace.id}").status_code == 404


def test_no_token_is_rejected(s: Setup) -> None:
    resp = s.alice.delete(s.url(s.bob), json={"confirm": s.bob.user.email})
    assert resp.status_code == 422
    assert s.alice.delete(s.url(s.bob)).status_code == 422
    assert s.confirm(s.alice, s.bob, "", s.bob.user.email) == 409
    assert s.is_member(s.bob)


def test_another_owners_token_is_rejected(s: Setup) -> None:
    body = s.preview(s.carol, s.bob)
    assert s.confirm(s.alice, s.bob, body["confirm_token"], s.bob.user.email) == 409
    assert s.is_member(s.bob)


def test_a_token_for_another_member_is_rejected(s: Setup) -> None:
    body = s.preview(s.alice, s.erin)
    assert s.confirm(s.alice, s.bob, body["confirm_token"], s.bob.user.email) == 409
    assert s.is_member(s.bob) and s.is_member(s.erin)


def test_an_expired_token_is_rejected(s: Setup) -> None:
    impact = s.preview(s.alice, s.bob)["impact"]
    stale, _ = confirm_tokens.issue(
        s.world.app.state.settings.secret_key.get_secret_value(),
        user=str(s.alice.id),
        action="member.remove",
        resource=f"{s.workspace.id}/{s.bob.id}",
        impact=impact,
        now=datetime.now(UTC) - timedelta(minutes=6),
    )
    assert s.confirm(s.alice, s.bob, stale, s.bob.user.email) == 409
    assert s.is_member(s.bob)


def test_a_changed_impact_invalidates_the_preview(s: Setup) -> None:
    body = s.preview(s.alice, s.bob)
    assert s.alice.patch(s.url(s.bob), json={"role": "analyst"}).status_code == 200
    assert s.confirm(s.alice, s.bob, body["confirm_token"], s.bob.user.email) == 409
    assert s.is_member(s.bob)
    fresh = s.preview(s.alice, s.bob)  # previewing again shows the new role
    assert fresh["impact"]["role"] == "analyst"
    assert s.confirm(s.alice, s.bob, fresh["confirm_token"], s.bob.user.email) == 204


def test_the_typed_confirmation_must_be_the_members_email(s: Setup) -> None:
    body = s.preview(s.alice, s.bob)
    for typed in ("", "yes", s.erin.user.email, s.bob.user.email + "x"):
        assert s.confirm(s.alice, s.bob, body["confirm_token"], typed) == 422
    assert s.is_member(s.bob)


def test_refusals_never_write_a_removal_audit_row(s: Setup) -> None:
    body = s.preview(s.alice, s.bob)
    s.confirm(s.alice, s.bob, body["confirm_token"], "wrong")
    s.confirm(s.carol, s.bob, body["confirm_token"], s.bob.user.email)
    assert "member.remove" not in s.actions()


def test_the_last_owner_cannot_even_be_previewed(world: World) -> None:
    alice = world.actor("alice")
    workspace = world.workspace("acme", alice.user)
    resp = alice.post(f"/api/workspaces/{workspace.id}/members/{alice.id}/delete-preview")
    assert resp.status_code == 409


def test_non_owners_cannot_preview(s: Setup) -> None:
    analyst = s.world.actor("dan")
    s.world.add_member(s.workspace, analyst.user, WorkspaceRole.ANALYST)
    assert analyst.post(f"{s.url(s.bob)}/delete-preview").status_code == 403
    assert s.bob.post(f"{s.url(s.erin)}/delete-preview").status_code == 403
