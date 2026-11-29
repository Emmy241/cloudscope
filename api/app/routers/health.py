"""Liveness, readiness and capability probes. Responses never include error details."""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Literal

from fastapi import APIRouter, Request, Response, status
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

router = APIRouter(tags=["health"])
log = logging.getLogger("cloudscope.health")

CheckState = Literal["ok", "fail"]


class Liveness(BaseModel):
    status: Literal["ok"]


class Readiness(BaseModel):
    status: Literal["ready", "unavailable"]
    checks: dict[str, CheckState]


@router.get("/healthz", response_model=Liveness)
def healthz() -> Liveness:
    return Liveness(status="ok")


async def _probe(name: str, check: Callable[[], None]) -> CheckState:
    try:
        await run_in_threadpool(check)
        return "ok"
    except Exception:
        log.warning("readiness check failed", extra={"check": name}, exc_info=True)
        return "fail"


@router.get(
    "/readyz",
    response_model=Readiness,
    responses={503: {"model": Readiness}},
)
async def readyz(request: Request, response: Response) -> Readiness:
    checks: dict[str, CheckState] = {
        "database": await _probe("database", request.app.state.db.check),
    }
    if any(state == "fail" for state in checks.values()):
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return Readiness(status="unavailable", checks=checks)
    return Readiness(status="ready", checks=checks)


class Capabilities(BaseModel):
    read_only: Literal[True]
    default_mode: Literal["fixture"]
    aws_mode: Literal["enabled", "disabled"]


@router.get("/capabilities", response_model=Capabilities)
def capabilities(request: Request) -> Capabilities:
    """What this deployment can do. CloudScope is read-only by construction (ADR-003): there is
    no setting that enables writes. AWS mode is an operator decision made in the environment."""
    enabled = request.app.state.settings.aws_mode_enabled
    return Capabilities(
        read_only=True, default_mode="fixture", aws_mode="enabled" if enabled else "disabled"
    )
