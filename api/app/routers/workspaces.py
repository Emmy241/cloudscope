from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, Query, Response, status

from app.models import ROLE_PERMISSIONS, Workspace, WorkspaceMember, WorkspaceRole
from app.schemas import (
    AuditEventOut,
    MemberAdd,
    MemberOut,
    MemberRemoval,
    MemberUpdate,
    RemovalPreviewOut,
    WorkspaceOut,
)
from app.security.deps import (
    AuditReader,
    AuthDep,
    DbDep,
    MembersManager,
    SettingsDep,
    WorkspaceReader,
)
from app.services import workspaces as svc

router = APIRouter(prefix="/workspaces", tags=["workspaces"])

MEMBER_NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "Member not found")
LAST_OWNER = HTTPException(status.HTTP_409_CONFLICT, "A workspace must keep at least one owner")


def _workspace_out(workspace: Workspace, role: WorkspaceRole) -> WorkspaceOut:
    return WorkspaceOut(
        id=workspace.id,
        name=workspace.name,
        slug=workspace.slug,
        is_demo=workspace.is_demo,
        created_at=workspace.created_at,
        my_role=role,
        my_permissions=sorted(p.value for p in ROLE_PERMISSIONS[role]),
    )


def _member_out(member: WorkspaceMember) -> MemberOut:
    return MemberOut(
        user_id=member.user_id,
        email=member.user.email,
        display_name=member.user.display_name,
        role=member.role,
        added_at=member.created_at,
    )


@router.get("", response_model=list[WorkspaceOut])
def list_workspaces(auth: AuthDep, db: DbDep) -> list[WorkspaceOut]:
    """Only workspaces the caller is a member of; there is no global listing."""
    return [_workspace_out(t, r) for t, r in svc.list_for_user(db, auth.user.id)]


@router.get("/{workspace_id}", response_model=WorkspaceOut)
def get_workspace(access: WorkspaceReader) -> WorkspaceOut:
    return _workspace_out(access.workspace, access.role)


@router.get("/{workspace_id}/members", response_model=list[MemberOut])
def list_members(access: WorkspaceReader, db: DbDep) -> list[MemberOut]:
    return [_member_out(m) for m in svc.list_members(db, access.workspace.id)]


@router.post(
    "/{workspace_id}/members", response_model=MemberOut, status_code=status.HTTP_201_CREATED
)
def add_member(body: MemberAdd, access: MembersManager, db: DbDep) -> MemberOut:
    try:
        member = svc.add_member(
            db, actor=access.user, workspace=access.workspace, email=body.email, role=body.role
        )
    except svc.NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No active user with that email") from None
    except svc.MemberExistsError:
        raise HTTPException(status.HTTP_409_CONFLICT, "User is already a member") from None
    return _member_out(member)


@router.patch("/{workspace_id}/members/{user_id}", response_model=MemberOut)
def change_member_role(
    user_id: uuid.UUID, body: MemberUpdate, access: MembersManager, db: DbDep
) -> MemberOut:
    try:
        member = svc.change_role(
            db, actor=access.user, workspace=access.workspace, user_id=user_id, role=body.role
        )
    except svc.NotFoundError:
        raise MEMBER_NOT_FOUND from None
    except svc.LastOwnerError:
        raise LAST_OWNER from None
    return _member_out(member)


@router.post("/{workspace_id}/members/{user_id}/delete-preview", response_model=RemovalPreviewOut)
def preview_member_removal(
    user_id: uuid.UUID, access: MembersManager, db: DbDep, settings: SettingsDep
) -> RemovalPreviewOut:
    """Dry run: changes nothing. Returns the impact and a 5-minute confirm token."""
    try:
        impact, token, expires_at = svc.preview_member_removal(
            db,
            secret_key=settings.secret_key.get_secret_value(),
            actor=access.user,
            workspace=access.workspace,
            user_id=user_id,
        )
    except svc.NotFoundError:
        raise MEMBER_NOT_FOUND from None
    except svc.LastOwnerError:
        raise LAST_OWNER from None
    return RemovalPreviewOut(
        impact=impact, confirm_token=token, expires_at=expires_at, confirm_with=str(impact["email"])
    )


@router.delete(
    "/{workspace_id}/members/{user_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={409: {"description": "Preview expired, invalid or impact changed"}},
)
def remove_member(
    user_id: uuid.UUID,
    body: MemberRemoval,
    access: MembersManager,
    db: DbDep,
    settings: SettingsDep,
) -> Response:
    try:
        svc.remove_member(
            db,
            secret_key=settings.secret_key.get_secret_value(),
            actor=access.user,
            workspace=access.workspace,
            user_id=user_id,
            confirm_token=body.confirm_token,
            confirm=body.confirm,
        )
    except svc.NotFoundError:
        raise MEMBER_NOT_FOUND from None
    except svc.LastOwnerError:
        raise LAST_OWNER from None
    except svc.ConfirmationError:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "The confirmation is invalid, expired or the impact has changed. Preview again.",
        ) from None
    except svc.TypedConfirmationError:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "Type the member's email to confirm."
        ) from None
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/{workspace_id}/audit", response_model=list[AuditEventOut])
def workspace_audit(
    access: AuditReader, db: DbDep, limit: int = Query(default=100, ge=1, le=500)
) -> list[AuditEventOut]:
    return [
        AuditEventOut.model_validate(e) for e in svc.audit_events(db, access.workspace.id, limit)
    ]
