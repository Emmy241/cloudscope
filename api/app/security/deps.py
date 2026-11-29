"""FastAPI dependencies that enforce authentication, CSRF and workspace authorization.

Every protected management route depends on one of:
* ``AuthDep``                   - valid session (any method); unsafe methods also need CSRF.
* ``require_workspace(permission)`` - the above plus membership of the path's workspace with a
  role that grants ``permission``.
Authorization is resolved from the server-side membership table only; nothing the client
sends (body fields, headers) can grant a role or select another workspace.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import delete, select
from sqlalchemy.orm import Session as DbSession

from app.config import Settings
from app.models import Permission, Session, User, Workspace, WorkspaceMember, WorkspaceRole
from app.security.tokens import CSRF_HEADER, SESSION_COOKIE, csrf_token_valid, hash_session_token

authz_log = logging.getLogger("cloudscope.authz")

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_LAST_SEEN_RESOLUTION = timedelta(seconds=60)

NOT_AUTHENTICATED = HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated")
WORKSPACE_NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "Workspace not found")


def get_settings_dep(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


def get_db(request: Request) -> Iterator[DbSession]:
    yield from request.app.state.db.session()


SettingsDep = Annotated[Settings, Depends(get_settings_dep)]
DbDep = Annotated[DbSession, Depends(get_db)]


def require_allowed_origin(request: Request, settings: SettingsDep) -> None:
    """Reject state-changing browser requests from foreign origins (login CSRF and
    defence in depth for CSRF tokens). Non-browser clients send no Origin header."""
    if request.method in SAFE_METHODS:
        return
    origin = request.headers.get("origin")
    if origin is not None and origin not in settings.allowed_origins:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Origin not allowed")


@dataclass(frozen=True)
class AuthContext:
    user: User
    session: Session
    session_token: str


def _utcnow() -> datetime:
    return datetime.now(UTC)


def get_auth_context(
    request: Request,
    db: DbDep,
    settings: SettingsDep,
    _origin: Annotated[None, Depends(require_allowed_origin)],
) -> AuthContext:
    token = request.cookies.get(SESSION_COOKIE)
    if not token or len(token) > 128:
        raise NOT_AUTHENTICATED

    session = db.scalar(select(Session).where(Session.token_hash == hash_session_token(token)))
    if session is None:
        raise NOT_AUTHENTICATED

    now = _utcnow()
    idle_limit = session.last_seen_at + timedelta(minutes=settings.session_idle_minutes)
    if now >= session.expires_at or now >= idle_limit or not session.user.is_active:
        db.execute(delete(Session).where(Session.id == session.id))
        db.commit()
        raise NOT_AUTHENTICATED

    if request.method not in SAFE_METHODS and not csrf_token_valid(
        request.headers.get(CSRF_HEADER), token, settings.secret_key.get_secret_value()
    ):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "CSRF token missing or invalid")

    if now - session.last_seen_at >= _LAST_SEEN_RESOLUTION:
        session.last_seen_at = now
        db.commit()

    return AuthContext(user=session.user, session=session, session_token=token)


AuthDep = Annotated[AuthContext, Depends(get_auth_context)]


@dataclass(frozen=True)
class WorkspaceAccess:
    auth: AuthContext
    workspace: Workspace
    role: WorkspaceRole

    @property
    def user(self) -> User:
        return self.auth.user


def require_workspace(permission: Permission) -> Callable[..., WorkspaceAccess]:
    """Dependency factory. Non-members get 404 (same as a missing workspace, so IDs cannot be
    probed); members whose role lacks ``permission`` get 403."""

    def dependency(workspace_id: uuid.UUID, auth: AuthDep, db: DbDep) -> WorkspaceAccess:
        row = db.execute(
            select(Workspace, WorkspaceMember.role)
            .join(WorkspaceMember, WorkspaceMember.workspace_id == Workspace.id)
            .where(Workspace.id == workspace_id, WorkspaceMember.user_id == auth.user.id)
        ).one_or_none()
        if row is None:
            authz_log.warning(
                "workspace access denied",
                extra={
                    "user_id": str(auth.user.id),
                    "workspace_id": str(workspace_id),
                    "reason": "not_member_or_missing",
                },
            )
            raise WORKSPACE_NOT_FOUND
        workspace, role = row
        if not role.can(permission):
            authz_log.warning(
                "workspace access denied",
                extra={
                    "user_id": str(auth.user.id),
                    "workspace_id": str(workspace_id),
                    "reason": "missing_permission",
                    "role": role.value,
                    "required": permission.value,
                },
            )
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Requires permission: {permission}")
        return WorkspaceAccess(auth=auth, workspace=workspace, role=role)

    return dependency


WorkspaceReader = Annotated[WorkspaceAccess, Depends(require_workspace(Permission.WORKSPACE_READ))]
MembersManager = Annotated[WorkspaceAccess, Depends(require_workspace(Permission.MEMBERS_MANAGE))]
AuditReader = Annotated[WorkspaceAccess, Depends(require_workspace(Permission.AUDIT_READ))]
Analyst = Annotated[WorkspaceAccess, Depends(require_workspace(Permission.ANALYSIS_RUN))]
DataDeleter = Annotated[WorkspaceAccess, Depends(require_workspace(Permission.DATA_DELETE))]
