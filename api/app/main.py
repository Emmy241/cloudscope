"""Application factory."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.config import AppEnv, Settings, get_settings
from app.db import Database
from app.logging_config import configure_logging
from app.middleware import RequestContextMiddleware
from app.routers import (
    accounts,
    attack_paths,
    auth,
    findings,
    health,
    reports,
    runs,
    workspaces,
)
from app.services.auth import LoginLimiter
from app.worker import RunWorker

log = logging.getLogger("cloudscope")

API_PREFIX = "/api"


def create_app(
    settings: Settings | None = None,
    database: Database | None = None,
) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level)
    db = database or Database(settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        log.info("startup", extra={"app_env": settings.app_env.value})
        worker = RunWorker(db, settings) if settings.run_worker else None
        if worker is not None:
            worker.begin()
        yield
        if worker is not None:
            worker.halt()
        db.dispose()

    show_docs = settings.app_env is not AppEnv.PRODUCTION
    app = FastAPI(
        title="CloudScope",
        version="0.1.0",
        lifespan=lifespan,
        docs_url=f"{API_PREFIX}/docs" if show_docs else None,
        redoc_url=None,
        openapi_url=f"{API_PREFIX}/openapi.json" if show_docs else None,
    )
    app.state.settings = settings
    app.state.db = db
    app.state.login_limiter = LoginLimiter(settings.login_attempts_per_minute)

    @app.exception_handler(RequestValidationError)
    async def validation_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        # Echo field locations and messages, never the submitted input.
        errors = [{"loc": e["loc"], "msg": e["msg"], "type": e["type"]} for e in exc.errors()]
        return JSONResponse(status_code=422, content={"detail": errors})

    # Unhandled exceptions are converted to a safe 500 by RequestContextMiddleware.
    app.include_router(health.router, prefix=API_PREFIX)
    app.include_router(auth.router, prefix=API_PREFIX)
    app.include_router(accounts.router, prefix=API_PREFIX)
    app.include_router(runs.router, prefix=API_PREFIX)
    app.include_router(findings.router, prefix=API_PREFIX)
    app.include_router(attack_paths.router, prefix=API_PREFIX)
    app.include_router(reports.router, prefix=API_PREFIX)
    app.include_router(workspaces.router, prefix=API_PREFIX)
    app.add_middleware(RequestContextMiddleware)
    return app
