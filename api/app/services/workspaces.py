"""Workspace and membership use cases. Callers must already hold a WorkspaceAccess for the workspace
(enforced by router dependencies); functions here re-scope every query by workspace_id and never
accept a workspace_id from request bodies."""

from __future__ import annotations

import re
import uuid
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app import audit
from app.models import ActorType, AuditEvent, User, Workspace, WorkspaceMember, WorkspaceRole
from app.security import confirm_tokens
from app.services.auth import find_user_by_email

SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$")


class LastOwnerError(Exception):
    """A workspace must always keep at least one owner."""


class MemberExistsError(Exception):
    pass


class NotFoundError(Exception):
    pass


class InvalidWorkspaceError(ValueError):
    pass


class ConfirmationError(Exception):
    """The confirm token is missing, expired, for another user or resource, or the impact
    changed since the preview. Deliberately one error: preview again."""


class TypedConfirmationError(Exception):
    """The typed confirmation does not match what the preview asked for."""


REMOVE_MEMBER = "member.remove"


def list_for_user(db: DbSession, user_id: uuid.UUID) -> list[tuple[Workspace, WorkspaceRole]]:
    rows = db.execute(
        select(Workspace, WorkspaceMember.role)
        .join(WorkspaceMember, WorkspaceMember.workspace_id == Workspace.id)
        .where(WorkspaceMember.user_id == user_id)
        .order_by(Workspace.name)
    ).all()
    return [(t, r) for t, r in rows]


def create(db: DbSession, *, name: str, slug: str, owner: User, is_demo: bool = False) -> Workspace:
    """Operator CLI only (no API route): creates a workspace with its first owner."""
    name = name.strip()
    if not 1 <= len(name) <= 120:
        raise InvalidWorkspaceError("name must be 1-120 characters")
    if not SLUG.fullmatch(slug):
        raise InvalidWorkspaceError("slug must be 3-40 lowercase letters, digits or hyphens")
    if db.scalar(select(Workspace.id).where(Workspace.slug == slug)) is not None:
        raise InvalidWorkspaceError("a workspace with that slug already exists")
    workspace = Workspace(name=name, slug=slug, is_demo=is_demo)
    db.add(workspace)
    db.flush()
    db.add(WorkspaceMember(workspace_id=workspace.id, user_id=owner.id, role=WorkspaceRole.OWNER))
    audit.record(
        db,
        action="workspace.create",
        actor_type=ActorType.SYSTEM,
        workspace_id=workspace.id,
        resource_type="workspace",
        resource_id=workspace.id,
        details={"first_owner": str(owner.id)},
    )
    db.commit()
    return workspace


def list_members(db: DbSession, workspace_id: uuid.UUID) -> list[WorkspaceMember]:
    return list(
        db.scalars(
            select(WorkspaceMember)
            .where(WorkspaceMember.workspace_id == workspace_id)
            .order_by(WorkspaceMember.created_at)
        )
    )


def _get_member(db: DbSession, workspace_id: uuid.UUID, user_id: uuid.UUID) -> WorkspaceMember:
    member = db.scalar(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == workspace_id, WorkspaceMember.user_id == user_id
        )
    )
    if member is None:
        raise NotFoundError
    return member


def _owner_count(db: DbSession, workspace_id: uuid.UUID) -> int:
    """Count owners while row-locking them, so two concurrent demotions/removals cannot both
    pass the check and leave the workspace without an owner."""
    owner_ids = db.scalars(
        select(WorkspaceMember.id)
        .where(
            WorkspaceMember.workspace_id == workspace_id,
            WorkspaceMember.role == WorkspaceRole.OWNER,
        )
        .with_for_update()
    ).all()
    return len(owner_ids)


def add_member(
    db: DbSession, *, actor: User, workspace: Workspace, email: str, role: WorkspaceRole
) -> WorkspaceMember:
    user = find_user_by_email(db, email)
    if user is None or not user.is_active:
        raise NotFoundError
    exists = db.scalar(
        select(WorkspaceMember.id).where(
            WorkspaceMember.workspace_id == workspace.id, WorkspaceMember.user_id == user.id
        )
    )
    if exists is not None:
        raise MemberExistsError
    member = WorkspaceMember(workspace_id=workspace.id, user_id=user.id, role=role)
    db.add(member)
    audit.record(
        db,
        action="member.add",
        actor_id=actor.id,
        workspace_id=workspace.id,
        resource_type="user",
        resource_id=user.id,
        details={"role": role.value},
    )
    db.commit()
    db.refresh(member)
    return member


def change_role(
    db: DbSession, *, actor: User, workspace: Workspace, user_id: uuid.UUID, role: WorkspaceRole
) -> WorkspaceMember:
    member = _get_member(db, workspace.id, user_id)
    demoting_owner = member.role is WorkspaceRole.OWNER and role is not WorkspaceRole.OWNER
    if demoting_owner and _owner_count(db, workspace.id) <= 1:
        raise LastOwnerError
    previous = member.role
    member.role = role
    audit.record(
        db,
        action="member.role_change",
        actor_id=actor.id,
        workspace_id=workspace.id,
        resource_type="user",
        resource_id=user_id,
        details={"from": previous.value, "to": role.value},
    )
    db.commit()
    return member


def _removal_impact(
    db: DbSession, workspace: Workspace, member: WorkspaceMember
) -> dict[str, object]:
    """Exactly what removing this member changes. A last owner cannot be removed at all."""
    if member.role is WorkspaceRole.OWNER and _owner_count(db, workspace.id) <= 1:
        raise LastOwnerError
    return {
        "workspace": str(workspace.id),
        "user": str(member.user_id),
        "email": member.user.email,
        "role": member.role.value,
        "memberships_removed": 1,
    }


def preview_member_removal(
    db: DbSession, *, secret_key: str, actor: User, workspace: Workspace, user_id: uuid.UUID
) -> tuple[dict[str, object], str, datetime]:
    """Dry run (ADR-009): changes nothing except an audit row; returns the impact and a
    confirm token bound to this user, this member and this impact."""
    member = _get_member(db, workspace.id, user_id)
    impact = _removal_impact(db, workspace, member)
    token, expires_at = confirm_tokens.issue(
        secret_key,
        user=str(actor.id),
        action=REMOVE_MEMBER,
        resource=f"{workspace.id}/{user_id}",
        impact=impact,
    )
    audit.record(
        db,
        action="member.delete_previewed",
        actor_id=actor.id,
        workspace_id=workspace.id,
        resource_type="user",
        resource_id=user_id,
        details={"role": member.role.value},
    )
    db.commit()
    return impact, token, expires_at


def remove_member(
    db: DbSession,
    *,
    secret_key: str,
    actor: User,
    workspace: Workspace,
    user_id: uuid.UUID,
    confirm_token: str,
    confirm: str,
) -> None:
    """Confirm step: the token must match the impact as it is now, and the typed confirmation
    must be the member's email. The deletion and its audit row commit together."""
    member = _get_member(db, workspace.id, user_id)
    impact = _removal_impact(db, workspace, member)
    if not confirm_tokens.verify(
        confirm_token,
        secret_key,
        user=str(actor.id),
        action=REMOVE_MEMBER,
        resource=f"{workspace.id}/{user_id}",
        impact=impact,
    ):
        db.rollback()
        raise ConfirmationError
    if confirm.strip().lower() != member.user.email.lower():
        db.rollback()
        raise TypedConfirmationError
    db.delete(member)
    audit.record(
        db,
        action=REMOVE_MEMBER,
        actor_id=actor.id,
        workspace_id=workspace.id,
        resource_type="user",
        resource_id=user_id,
        details={"role": member.role.value, "memberships_removed": 1},
    )
    db.commit()


def audit_events(db: DbSession, workspace_id: uuid.UUID, limit: int = 100) -> list[AuditEvent]:
    return list(
        db.scalars(
            select(AuditEvent)
            .where(AuditEvent.workspace_id == workspace_id)
            .order_by(AuditEvent.occurred_at.desc())
            .limit(limit)
        )
    )
