"""Audit trail for material actions. Details are redacted and must never carry passwords,
tokens, keys or payload content."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.orm import Session as DbSession

from app.logging_config import request_id_var
from app.models import ActorType, AuditEvent, AuditOutcome
from app.security.redaction import redact


def record(
    db: DbSession,
    *,
    action: str,
    outcome: AuditOutcome = AuditOutcome.SUCCESS,
    actor_type: ActorType = ActorType.USER,
    actor_id: uuid.UUID | None = None,
    workspace_id: uuid.UUID | None = None,
    resource_type: str | None = None,
    resource_id: uuid.UUID | str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditEvent:
    """Add an audit event to the current transaction (the caller commits)."""
    event = AuditEvent(
        action=action,
        outcome=outcome,
        actor_type=actor_type,
        actor_id=actor_id,
        workspace_id=workspace_id,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else None,
        correlation_id=request_id_var.get(),
        details=redact(details or {}),
    )
    db.add(event)
    return event
