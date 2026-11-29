"""Cloud accounts, fixture bundles, preflight and run queueing (M2). Every route is scoped to a
workspace the caller belongs to; every account and bundle query re-checks that workspace."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, HTTPException, Request, Response, status
from sqlalchemy import select
from starlette.concurrency import run_in_threadpool

from app.collector.fixture.bundle import MAX_BYTES, BundleError
from app.models import AnalysisRun, CloudAccount
from app.schemas import (
    AccountCreate,
    AccountCreatedOut,
    AccountOut,
    AccountRemoval,
    BundleOut,
    PreflightOut,
    RemovalPreviewOut,
    RunOut,
    RunStart,
    RunSummaryOut,
    ScenarioOut,
)
from app.security.deps import Analyst, DataDeleter, DbDep, SettingsDep, WorkspaceReader
from app.services import accounts as svc
from app.services import runs as run_service
from app.services import scenarios
from app.services.views import run_out

router = APIRouter(prefix="/workspaces/{workspace_id}", tags=["accounts"])

ACCOUNT_NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "Account not found")


def _account_out(db: DbDep, account: CloudAccount) -> AccountOut:
    check = svc.latest_preflight(db, account.id)
    latest = db.scalar(
        select(AnalysisRun)
        .where(AnalysisRun.account_id == account.id)
        .order_by(AnalysisRun.number.desc())
        .limit(1)
    )
    if check is not None and check.status != "ok":
        health = "preflight_failed"
    elif check is None or check.expires_at <= datetime.now(UTC):
        health = "preflight_required"
    else:
        health = "ready"
    return AccountOut(
        id=account.id,
        label=account.label,
        mode=account.mode,
        aws_account_id=account.aws_account_id,
        role_arn=account.role_arn,
        regions=list(account.regions),
        source=account.scenario_key or ("upload" if account.mode == "fixture" else "aws"),
        external_id_last4=account.external_id_last4,
        created_at=account.created_at,
        health=health,
        preflight=PreflightOut.model_validate(check) if check else None,
        latest_run=(
            RunSummaryOut(
                id=latest.id,
                number=latest.number,
                status=latest.status,
                requested_at=latest.requested_at,
                finished_at=latest.finished_at,
            )
            if latest
            else None
        ),
    )


def _load(db: DbDep, workspace_id: uuid.UUID, account_id: uuid.UUID) -> CloudAccount:
    try:
        return svc.get_account(db, workspace_id, account_id)
    except svc.NotFoundError:
        raise ACCOUNT_NOT_FOUND from None


@router.get("/scenarios", response_model=list[ScenarioOut])
def list_scenarios(access: WorkspaceReader) -> list[ScenarioOut]:
    return [
        ScenarioOut(
            key=s.key,
            title=s.title,
            description=s.description,
            account_id=s.account_id,
            regions=list(s.regions),
        )
        for s in scenarios.catalogue()
    ]


@router.get("/fixture-bundles", response_model=list[BundleOut])
def list_bundles(access: WorkspaceReader, db: DbDep) -> list[BundleOut]:
    return [BundleOut.model_validate(b) for b in svc.list_bundles(db, access.workspace.id)]


@router.post(
    "/fixture-bundles",
    response_model=BundleOut,
    status_code=status.HTTP_201_CREATED,
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": {"type": "object"}}},
        }
    },
    responses={413: {"description": "Over 5 MB"}, 422: {"description": "Bundle rejected"}},
)
async def upload_fixture_bundle(request: Request, access: Analyst, db: DbDep) -> BundleOut:
    """Upload a synthetic bundle. It is untrusted: size, depth, NUL, schema, operation
    allowlist, caps and the secret-shape scan all apply before anything is stored."""
    declared = request.headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > MAX_BYTES:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "Bundle exceeds 5 MB")
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BYTES:
            raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "Bundle exceeds 5 MB")
    try:
        row = await run_in_threadpool(
            svc.store_bundle, db, actor=access.user, workspace=access.workspace, raw=bytes(body)
        )
    except BundleError as exc:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, f"Bundle rejected: {exc.reason}"
        ) from None
    except svc.ConflictError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, exc.reason) from None
    return BundleOut.model_validate(row)


@router.get("/accounts", response_model=list[AccountOut])
def list_accounts(access: WorkspaceReader, db: DbDep) -> list[AccountOut]:
    return [_account_out(db, a) for a in svc.list_accounts(db, access.workspace.id)]


@router.post(
    "/accounts",
    response_model=AccountCreatedOut,
    status_code=status.HTTP_201_CREATED,
    responses={409: {"description": "Label taken, or AWS mode disabled by the operator"}},
)
def register_account(
    body: AccountCreate, access: Analyst, db: DbDep, settings: SettingsDep
) -> AccountCreatedOut:
    """Fixture mode: identity comes from the scenario. AWS mode: the role ARN's account must be
    on the operator's allowlist; the response shows the ExternalId and trust policy once."""
    external_id: str | None = None
    try:
        if body.mode == "aws":
            if body.scenario_key or body.fixture_bundle_id:
                raise svc.InvalidAwsAccountError("AWS accounts take a role ARN, not a scenario.")
            account, external_id = svc.register_aws_account(
                db,
                actor=access.user,
                workspace=access.workspace,
                label=body.label,
                role_arn=body.role_arn or "",
                regions=list(body.regions or []),
                aws_enabled=settings.aws_mode_enabled,
                allowed_account_ids=settings.aws_account_allowlist,
                secret_key=settings.secret_key.get_secret_value(),
            )
        else:
            if body.role_arn or body.regions:
                raise svc.InvalidAwsAccountError("Fixture accounts take a scenario, not a role.")
            account = svc.register_fixture_account(
                db,
                actor=access.user,
                workspace=access.workspace,
                label=body.label,
                scenario_key=body.scenario_key,
                fixture_bundle_id=body.fixture_bundle_id,
            )
    except svc.AwsModeDisabledError:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "AWS mode is disabled by the operator."
        ) from None
    except svc.InvalidAwsAccountError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, exc.reason) from None
    except svc.NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Scenario or bundle not found") from None
    except svc.ConflictError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, exc.reason) from None
    except BundleError as exc:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, f"Bundle rejected: {exc.reason}"
        ) from None
    out = AccountCreatedOut(**_account_out(db, account).model_dump())
    if external_id is not None:
        out.external_id = external_id
        out.trust_policy = svc.trust_policy_for(
            settings.aws_source_account_id or "<YOUR-CLOUDSCOPE-SOURCE-ACCOUNT-ID>", external_id
        )
    return out


@router.get("/accounts/{account_id}", response_model=AccountOut)
def get_account(account_id: uuid.UUID, access: WorkspaceReader, db: DbDep) -> AccountOut:
    return _account_out(db, _load(db, access.workspace.id, account_id))


@router.post("/accounts/{account_id}/preflight", response_model=PreflightOut)
def preflight(
    account_id: uuid.UUID, access: Analyst, db: DbDep, settings: SettingsDep
) -> PreflightOut:
    """Resolve and show the identity CloudScope would act as. Changes nothing in the cloud."""
    account = _load(db, access.workspace.id, account_id)
    check = svc.preflight(
        db,
        actor=access.user,
        account=account,
        secret_key=settings.secret_key.get_secret_value(),
        aws_enabled=settings.aws_mode_enabled,
    )
    return PreflightOut.model_validate(check)


@router.post(
    "/accounts/{account_id}/runs",
    response_model=RunOut,
    status_code=status.HTTP_201_CREATED,
    responses={
        409: {"description": "Preflight required, or a run is already active"},
        422: {"description": "Typed account ID does not match the resolved identity"},
        429: {"description": "Too many runs started in this workspace"},
    },
)
def queue_run(
    account_id: uuid.UUID, body: RunStart, access: Analyst, db: DbDep, settings: SettingsDep
) -> RunOut:
    account = _load(db, access.workspace.id, account_id)
    try:
        run = run_service.queue_run(
            db,
            actor=access.user,
            account=account,
            confirm_account_id=body.confirm_account_id,
            runs_per_hour=settings.runs_per_hour_per_workspace,
        )
    except run_service.PreflightRequiredError:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "Run a preflight first: none is valid for this account."
        ) from None
    except run_service.AccountIdMismatchError:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            "Type the account ID shown by the preflight to confirm.",
        ) from None
    except run_service.ActiveRunError:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "A run for this account is already queued or running."
        ) from None
    except run_service.RateLimitedError:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS, "Too many runs started in this workspace."
        ) from None
    return run_out(db, run)


@router.post("/accounts/{account_id}/delete-preview", response_model=RemovalPreviewOut)
def preview_account_removal(
    account_id: uuid.UUID, access: DataDeleter, db: DbDep, settings: SettingsDep
) -> RemovalPreviewOut:
    """Dry run: changes nothing. Returns what deleting the account would remove."""
    account = _load(db, access.workspace.id, account_id)
    impact, token, expires_at = svc.preview_account_removal(
        db, secret_key=settings.secret_key.get_secret_value(), actor=access.user, account=account
    )
    return RemovalPreviewOut(
        impact=impact,
        confirm_token=token,
        expires_at=expires_at,
        confirm_with=account.aws_account_id,
    )


@router.delete(
    "/accounts/{account_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={409: {"description": "Preview expired, invalid or impact changed"}},
)
def remove_account(
    account_id: uuid.UUID,
    body: AccountRemoval,
    access: DataDeleter,
    db: DbDep,
    settings: SettingsDep,
) -> Response:
    account = _load(db, access.workspace.id, account_id)
    try:
        svc.remove_account(
            db,
            secret_key=settings.secret_key.get_secret_value(),
            actor=access.user,
            account=account,
            confirm_token=body.confirm_token,
            confirm=body.confirm,
        )
    except svc.ConfirmationError:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "The confirmation is invalid, expired or the impact has changed. Preview again.",
        ) from None
    except svc.TypedConfirmationError:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "Type the AWS account ID to confirm."
        ) from None
    return Response(status_code=status.HTTP_204_NO_CONTENT)
