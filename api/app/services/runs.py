"""Analysis runs: queueing (identity before collection) and processing (collect, normalise,
persist, then run the rule pack). Attack paths join in M5."""

from __future__ import annotations

import hashlib
import json
import logging
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession

from app import audit
from app.collector.base import CallFailedError, CloudApi, Collection
from app.collector.collect import COLLECTOR_VERSION, collect, coverage
from app.collector.fixture.api import FixtureCloudApi
from app.collector.fixture.bundle import BundleError
from app.collector.operations import OPERATIONS
from app.domain.graph.build import build_graph
from app.domain.graph.paths import MAX_DEPTH, MAX_EDGES_VISITED, MAX_PATHS, find_paths
from app.domain.inventory.normalise import Item, counts, key_hasher, normalise, secret_hits
from app.domain.inventory.secrets import redact_secrets
from app.domain.rules.base import InventoryView, RuleResult
from app.domain.rules.pack import RULE_PACK_VERSION, pack_hash, run_pack, view_from_collection
from app.models import (
    ActorType,
    AnalysisRun,
    AttackPathRow,
    CloudAccount,
    CollectionCallRow,
    Finding,
    GraphEdge,
    GraphNode,
    InventoryItem,
    RuleResultRow,
    Snapshot,
    User,
)
from app.services import accounts as account_service

log = logging.getLogger("cloudscope.runs")

RUN_DEADLINE = timedelta(minutes=10)
SNAPSHOT_SCHEMA = "1.0"


class PreflightRequiredError(Exception):
    """No preflight, an expired one, or one whose identity did not resolve cleanly."""


class AccountIdMismatchError(Exception):
    """The typed account ID differs from the identity the preflight resolved."""


class ActiveRunError(Exception):
    pass


class RateLimitedError(Exception):
    pass


def queue_run(
    db: DbSession,
    *,
    actor: User,
    account: CloudAccount,
    confirm_account_id: str,
    runs_per_hour: int,
    now: datetime | None = None,
) -> AnalysisRun:
    now = now or datetime.now(UTC)
    # Serialise run creation per account (numbering) and read the latest preflight.
    db.execute(select(CloudAccount.id).where(CloudAccount.id == account.id).with_for_update())
    check = account_service.latest_preflight(db, account.id)
    if check is None or check.status != "ok" or check.expires_at <= now:
        db.rollback()
        raise PreflightRequiredError
    typed = confirm_account_id.strip()
    if typed != check.caller_account_id or typed != account.aws_account_id:
        db.rollback()
        raise AccountIdMismatchError
    recent = db.scalar(
        select(func.count())
        .select_from(AnalysisRun)
        .where(
            AnalysisRun.workspace_id == account.workspace_id,
            AnalysisRun.requested_at > now - timedelta(hours=1),
        )
    )
    if (recent or 0) >= runs_per_hour:
        db.rollback()
        raise RateLimitedError
    number = (
        db.scalar(select(func.max(AnalysisRun.number)).where(AnalysisRun.account_id == account.id))
        or 0
    ) + 1
    run = AnalysisRun(
        workspace_id=account.workspace_id,
        account_id=account.id,
        number=number,
        status="queued",
        mode=account.mode,
        scope={
            "aws_account_id": check.caller_account_id,
            "role_arn": check.caller_arn,
            "regions": check.regions,
            "alias": check.alias,
            "mode": account.mode,
            "synthetic": check.synthetic,
            "source": account.scenario_key or "upload",
        },
        preflight_id=check.id,
        requested_by=actor.id,
        requested_at=now,
    )
    db.add(run)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise ActiveRunError from None
    audit.record(
        db,
        action="run.queue",
        actor_id=actor.id,
        workspace_id=account.workspace_id,
        resource_type="analysis_run",
        resource_id=run.id,
        details={"account": str(account.id), "number": number, "mode": account.mode},
    )
    db.commit()
    return run


# --- processing -------------------------------------------------------------------------


def _finish(db: DbSession, run: AnalysisRun, status: str, reason: str | None = None) -> None:
    run.status = status
    run.failure_reason = reason
    run.finished_at = datetime.now(UTC)
    audit.record(
        db,
        action=f"run.{status}",
        actor_type=ActorType.SYSTEM,
        workspace_id=run.workspace_id,
        resource_type="analysis_run",
        resource_id=run.id,
        details={"number": run.number, **({"reason": reason} if reason else {})},
    )
    db.commit()


def process(db: DbSession, run: AnalysisRun, *, secret_key: str, aws_enabled: bool = False) -> None:
    """Collect, normalise and persist one claimed run. Never raises: every failure ends the
    run as `failed` with a short reason code."""
    started = datetime.now(UTC)
    try:
        account = db.get(CloudAccount, run.account_id)
        if account is None:
            _finish(db, run, "failed", "account_missing")
            return
        api: CloudApi
        as_of: datetime | None = None
        if account.mode == "aws":
            if not aws_enabled:
                _finish(db, run, "failed", "aws_mode_disabled")
                return
            api = account_service.aws_api_for(account, secret_key, f"cloudscope-run-{run.number}")
        else:
            try:
                bundle = account_service.bundle_for(db, account)
                api = FixtureCloudApi(bundle)
                # Fixtures are a point in time: hygiene rules measure age against it.
                as_of = bundle.collected_at
            except (BundleError, KeyError):
                _finish(db, run, "failed", "bundle_invalid")
                return
        try:
            identity = api.identity()
        except CallFailedError as exc:
            _finish(db, run, "failed", f"identity_unavailable:{exc.code}"[:120])
            return
        if identity.account_id != run.scope.get("aws_account_id"):
            _finish(db, run, "failed", "identity_mismatch")
            return
        collection = collect(api, lambda: datetime.now(UTC))
        key_mac = key_hasher(secret_key)
        items = normalise(collection, key_mac)
        # Access key IDs are call targets (GetAccessKeyLastUsed) but must never be stored:
        # persist the same HMAC the inventory uses as the key's natural key.
        for call in collection.calls:
            if call.target is not None and OPERATIONS[call.operation].target == "access_key":
                call.target = key_mac(call.target)
        redactions = 0
        if secret_hits(items):
            if account.mode == "fixture":
                # Fixture mode: a secret-shaped value anywhere means the data is unacceptable.
                _finish(db, run, "failed", "secret_shaped_value")
                return
            # AWS mode: cloud metadata is free text; redact in place and say so (PLAN §1.10).
            items, redactions = _redact(items)
        if datetime.now(UTC) - started > RUN_DEADLINE:
            _finish(db, run, "failed", "deadline_exceeded")
            return
        for position, call in enumerate(collection.calls):
            db.add(
                CollectionCallRow(
                    run_id=run.id,
                    position=position,
                    operation=call.operation,
                    target=call.target,
                    region=call.region,
                    outcome=call.outcome,
                    pages=call.pages,
                    items=call.items,
                    error_code=call.error_code,
                    absent=call.absent,
                )
            )
        canonical = json.dumps(
            [[i.kind, i.natural_key, i.arn, i.name, i.attributes] for i in items],
            sort_keys=True,
            separators=(",", ":"),
        )
        snapshot = Snapshot(
            run_id=run.id,
            schema_version=SNAPSHOT_SCHEMA,
            content_sha256=hashlib.sha256(canonical.encode()).hexdigest(),
            collected_at=collection.collected_at,
            counts=counts(items),
            identity={
                "account_id": identity.account_id,
                "role_arn": identity.role_arn,
                "alias": identity.alias,
                "regions": list(identity.regions),
                "synthetic": identity.synthetic,
            },
        )
        db.add(snapshot)
        db.flush()
        db.add_all(
            InventoryItem(
                snapshot_id=snapshot.id,
                kind=i.kind,
                natural_key=i.natural_key,
                arn=i.arn,
                name=i.name,
                attributes=i.attributes,
            )
            for i in items
        )
        _analyse(db, run, collection, items, as_of)
        cov = coverage(collection)
        if redactions:
            cov["secret_redactions"] = redactions
        run.coverage = cov
        run.collector_version = COLLECTOR_VERSION
        _finish(db, run, "completed" if cov["complete"] else "partial")
    except Exception:
        log.exception("run processing failed", extra={"run_id": str(run.id)})
        db.rollback()
        fresh = db.get(AnalysisRun, run.id)
        if fresh is not None:
            _finish(db, fresh, "failed", "internal_error")


def _analyse(
    db: DbSession,
    run: AnalysisRun,
    collection: Collection,
    items: list[Item],
    as_of: datetime | None,
) -> None:
    """Run the rule pack over the normalised inventory and store results and findings, then
    build the attack-path graph from the same view and results."""
    view = view_from_collection(collection, items, as_of)
    results = run_pack(view)
    run.rule_pack_version = RULE_PACK_VERSION
    run.rule_pack_hash = pack_hash()
    seen: set[str] = set()
    for result in results:
        finding_id = None
        draft = result.finding
        if draft is not None and draft.fingerprint not in seen:
            seen.add(draft.fingerprint)
            row = Finding(
                run_id=run.id,
                workspace_id=run.workspace_id,
                rule_id=draft.rule_id,
                rule_version=draft.rule_version,
                severity=draft.severity,
                confidence=draft.confidence,
                principal_arn=draft.principal_arn,
                resource_arn=draft.resource_arn,
                title=draft.title[:300],
                rationale=draft.rationale,
                facts_json=draft.facts,
                inferences_json=draft.inferences,
                remediation=draft.remediation,
                example_json=draft.example,
                verification=draft.verification,
                fingerprint=draft.fingerprint,
            )
            db.add(row)
            db.flush()
            finding_id = row.id
        db.add(
            RuleResultRow(
                run_id=run.id,
                rule_id=result.rule_id,
                subject_key=result.subject_key[:800],
                outcome=result.outcome,
                reason=(result.reason or None) and result.reason[:600],
                finding_id=finding_id,
            )
        )
    _attack_paths(db, run, view, results)


def _attack_paths(
    db: DbSession, run: AnalysisRun, view: InventoryView, results: list[RuleResult]
) -> None:
    graph = build_graph(view, results)
    search = find_paths(graph)
    db.add_all(
        GraphNode(run_id=run.id, key=n.key, kind=n.kind, label=n.label[:512], attrs=n.attrs)
        for n in graph.nodes.values()
    )
    db.add_all(
        GraphEdge(
            run_id=run.id,
            edge_key=e.key,
            source_key=e.source,
            target_key=e.target,
            kind=e.kind,
            provenance=e.provenance,
            confidence=e.confidence,
            rule_id=e.rule_id,
            label=e.label[:200],
            evidence_json=e.evidence,
            assumptions_json=e.assumptions,
        )
        for e in graph.edges
    )
    db.add_all(
        AttackPathRow(
            run_id=run.id,
            workspace_id=run.workspace_id,
            position=position,
            entry_node=p.entry,
            target_node=p.target,
            entry_basis=p.entry_basis,
            length=len(p.edges),
            confidence=p.confidence,
            steps_json=p.steps,
            fingerprint=p.fingerprint,
        )
        for position, p in enumerate(search.paths)
    )
    run.path_search = {
        "paths": len(search.paths),
        "edges_visited": search.edges_visited,
        "stopped_by": search.stopped_by,
        "max_depth": MAX_DEPTH,
        "max_paths": MAX_PATHS,
        "max_edges_visited": MAX_EDGES_VISITED,
        "nodes": len(graph.nodes),
        "edges": len(graph.edges),
    }


def _redact(items: list[Item]) -> tuple[list[Item], int]:
    out, total = [], 0
    for item in items:
        name, n1 = redact_secrets(item.name)
        arn, n2 = redact_secrets(item.arn)
        attributes, n3 = redact_secrets(item.attributes)
        total += n1 + n2 + n3
        out.append(Item(item.kind, item.natural_key, arn, name, attributes))
    return out, total


def claim_next(db: DbSession) -> AnalysisRun | None:
    """Claim the oldest queued run; concurrent workers skip rows another one holds."""
    run = db.scalar(
        select(AnalysisRun)
        .where(AnalysisRun.status == "queued")
        .order_by(AnalysisRun.requested_at)
        .limit(1)
        .with_for_update(skip_locked=True)
    )
    if run is None:
        db.rollback()
        return None
    run.status = "running"
    run.started_at = datetime.now(UTC)
    db.commit()
    return run


def process_next(db: DbSession, *, secret_key: str, aws_enabled: bool = False) -> uuid.UUID | None:
    run = claim_next(db)
    if run is None:
        return None
    process(db, run, secret_key=secret_key, aws_enabled=aws_enabled)
    return run.id


def recover_orphans(db: DbSession) -> int:
    """At startup, runs left `running` by a previous process can never finish: fail them."""
    result = db.execute(
        update(AnalysisRun)
        .where(AnalysisRun.status == "running")
        .values(status="failed", failure_reason="worker_restarted", finished_at=datetime.now(UTC))
    )
    db.commit()
    return int(result.rowcount or 0)  # type: ignore[attr-defined]


def run_summary(run: AnalysisRun) -> dict[str, Any]:
    return {"number": run.number, "status": run.status}
