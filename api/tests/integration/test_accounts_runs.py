"""Fixture accounts, preflight, runs and inventory end to end against Postgres (M2).

AC: local fixture mode works without cloud credentials; account and role identity are shown
before collection; collection handles denied/throttled calls; secret material is never
stored (fixture side).
"""

from __future__ import annotations

import json
import logging
import os
import re
import socket
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select, text, update

from app.models import AnalysisRun, AuditEvent, PreflightCheck, WorkspaceRole
from app.services import runs as run_service
from tests.integration.conftest import Actor, World

pytestmark = pytest.mark.integration

SCENARIOS = Path(__file__).parents[2] / "fixtures" / "scenarios"
S1 = "s1-passrole-escalation"


class Acme:
    def __init__(self, world: World) -> None:
        self.world = world
        self.owner = world.actor("alice")
        self.analyst = world.actor("dan")
        self.viewer = world.actor("erin")
        self.workspace = world.workspace("acme", self.owner.user)
        world.add_member(self.workspace, self.analyst.user, WorkspaceRole.ANALYST)
        world.add_member(self.workspace, self.viewer.user, WorkspaceRole.VIEWER)
        self.base = f"/api/workspaces/{self.workspace.id}"

    def register(self, scenario: str = S1, label: str | None = None) -> dict[str, Any]:
        resp = self.analyst.post(
            f"{self.base}/accounts", json={"label": label or scenario, "scenario_key": scenario}
        )
        assert resp.status_code == 201, resp.text
        body: dict[str, Any] = resp.json()
        return body

    def preflight(self, account: dict[str, Any]) -> dict[str, Any]:
        resp = self.analyst.post(f"{self.base}/accounts/{account['id']}/preflight")
        assert resp.status_code == 200, resp.text
        body: dict[str, Any] = resp.json()
        return body

    def queue(self, account: dict[str, Any], typed: str) -> Any:
        return self.analyst.post(
            f"{self.base}/accounts/{account['id']}/runs", json={"confirm_account_id": typed}
        )


@pytest.fixture
def acme(world: World) -> Acme:
    return Acme(world)


# --- identity before collection ----------------------------------------------------------


def test_identity_comes_from_the_bundle_not_the_client(acme: Acme) -> None:
    account = acme.register()
    assert account["aws_account_id"] == "111122223333"
    assert account["role_arn"] == "arn:aws:iam::111122223333:role/CloudScopeReadOnly"
    assert account["regions"] == ["eu-west-1"] and account["mode"] == "fixture"
    assert account["health"] == "preflight_required" and account["preflight"] is None
    smuggled = acme.analyst.post(
        f"{acme.base}/accounts",
        json={"label": "x", "scenario_key": S1, "aws_account_id": "444455556666"},
    )
    assert smuggled.status_code == 422


def test_run_requires_a_fresh_preflight_and_the_typed_account_id(acme: Acme) -> None:
    account = acme.register()
    assert acme.queue(account, "111122223333").status_code == 409  # no preflight yet
    check = acme.preflight(account)
    assert check["status"] == "ok" and check["synthetic"] is True
    assert check["caller_account_id"] == "111122223333"
    assert check["caller_arn"].endswith(":role/CloudScopeReadOnly")
    expires = datetime.fromisoformat(check["expires_at"])
    assert timedelta(minutes=9) < expires - datetime.now(UTC) <= timedelta(minutes=10)
    for typed in ("", "444455556666", "11112222333", "111122223333x"):
        assert acme.queue(account, typed).status_code == 422, typed
    queued = acme.queue(account, " 111122223333 ")
    assert queued.status_code == 201
    run = queued.json()
    assert run["status"] == "queued" and run["number"] == 1
    assert run["scope"]["aws_account_id"] == "111122223333" and run["scope"]["synthetic"]
    # One active run per account (database index).
    assert acme.queue(account, "111122223333").status_code == 409


def test_an_expired_preflight_is_not_enough(acme: Acme) -> None:
    account = acme.register()
    acme.preflight(account)
    with acme.world.database.session_factory() as db:
        db.execute(
            update(PreflightCheck).values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
        )
        db.commit()
    assert acme.queue(account, "111122223333").status_code == 409
    listed = acme.viewer.get(f"{acme.base}/accounts/{account['id']}").json()
    assert listed["health"] == "preflight_required"


def test_viewers_cannot_preflight_or_run(acme: Acme) -> None:
    account = acme.register()
    assert acme.viewer.post(f"{acme.base}/accounts/{account['id']}/preflight").status_code == 403
    resp = acme.viewer.post(
        f"{acme.base}/accounts/{account['id']}/runs", json={"confirm_account_id": "111122223333"}
    )
    assert resp.status_code == 403


# --- runs per scenario (golden) ----------------------------------------------------------


@pytest.mark.parametrize("scenario", sorted(p.name for p in SCENARIOS.iterdir() if p.is_dir()))
def test_every_scenario_runs_end_to_end_and_matches_golden(acme: Acme, scenario: str) -> None:
    expected = json.loads((SCENARIOS / scenario / "expected.json").read_text(encoding="utf-8"))
    run = acme.world.fixture_run(acme.analyst, acme.workspace.id, scenario)
    assert run["status"] == expected["status"]
    assert run["inventory_counts"] == expected["inventory"]
    assert run["coverage"] == expected["coverage"]
    assert len(run["calls"]) == expected["coverage"]["calls"]
    assert run["collector_version"] == "1.0.0" and run["finished_at"]


def test_partial_run_lists_denied_and_throttled_calls_with_codes_only(acme: Acme) -> None:
    run = acme.world.fixture_run(acme.analyst, acme.workspace.id, "s5-partial-coverage")
    assert run["status"] == "partial"
    gaps = [
        (c["operation"], c["target"], c["outcome"], c["error_code"])
        for c in run["calls"]
        if c["outcome"] != "ok"
    ]
    assert ("s3:GetBucketPolicy", "customer-exports", "denied", "AccessDenied") in gaps
    assert any(g[2] == "throttled" and g[3] == "Throttling" for g in gaps)
    absent = [c for c in run["calls"] if c["absent"]]
    assert absent and all(c["outcome"] == "ok" for c in absent)  # absent config is a fact


def test_fixture_runs_need_no_aws_credentials_or_network(
    acme: Acme, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in list(os.environ):
        if name.startswith("AWS_"):
            monkeypatch.delenv(name)
    real_connect = socket.socket.connect

    def local_only(sock: socket.socket, address: Any) -> Any:
        host = address[0] if isinstance(address, tuple) else str(address)
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise OSError(f"network blocked in test: {host}")
        return real_connect(sock, address)

    monkeypatch.setattr(socket.socket, "connect", local_only)
    run = acme.world.fixture_run(acme.analyst, acme.workspace.id, S1)
    assert run["status"] == "completed"


# --- inventory ------------------------------------------------------------------------------


def test_inventory_filters_search_and_detail(acme: Acme) -> None:
    run = acme.world.fixture_run(acme.analyst, acme.workspace.id, S1)
    url = f"{acme.base}/runs/{run['id']}/inventory"
    roles = acme.viewer.get(f"{url}?kind=role").json()
    assert roles["total"] == 3 and {i["name"] for i in roles["items"]} >= {"ops-automation"}
    found = acme.viewer.get(f"{url}?q=alice").json()
    assert {i["kind"] for i in found["items"]} == {"user", "inline_policy"} or found["total"] >= 1
    assert acme.viewer.get(f"{url}?q=%25").json()["total"] == 0  # LIKE wildcards are escaped
    assert acme.viewer.get(f"{url}?kind=secrets").status_code == 422
    alice = next(
        i for i in acme.viewer.get(f"{url}?kind=user").json()["items"] if i["name"] == "dev-alice"
    )
    detail = acme.viewer.get(f"{url}/{alice['id']}").json()
    assert detail["attributes"]["inline_policies"] == ["lambda-deploy"]
    keys = acme.viewer.get(f"{url}?kind=access_key").json()["items"]
    assert keys and all(k["name"].startswith("…") for k in keys)


def test_other_workspaces_cannot_reach_runs_or_items(acme: Acme, world: World) -> None:
    run = acme.world.fixture_run(acme.analyst, acme.workspace.id, S1)
    carol = world.actor("carol")
    globex = world.workspace("globex", carol.user)
    for path in (f"/runs/{run['id']}", f"/runs/{run['id']}/inventory"):
        assert carol.get(f"/api/workspaces/{globex.id}{path}").status_code == 404
        assert carol.get(f"{acme.base}{path}").status_code == 404


# --- bundle upload ---------------------------------------------------------------------------


def _upload(actor: Actor, base: str, raw: bytes) -> Any:
    return actor.client.post(
        f"{base}/fixture-bundles",
        content=raw,
        headers={**actor.headers(), "Content-Type": "application/json"},
    )


def _s1(mutate: Any = None) -> bytes:
    data = json.loads((SCENARIOS / S1 / "bundle.json").read_text(encoding="utf-8"))
    data["scenario"] = "uploaded-s1"
    if mutate:
        mutate(data)
    return json.dumps(data).encode()


def test_an_uploaded_bundle_can_back_an_account(acme: Acme) -> None:
    resp = _upload(acme.analyst, acme.base, _s1())
    assert resp.status_code == 201, resp.text
    bundle = resp.json()
    assert bundle["scenario"] == "uploaded-s1" and bundle["account_id"] == "111122223333"
    assert _upload(acme.analyst, acme.base, _s1()).status_code == 409  # duplicate
    account = acme.analyst.post(
        f"{acme.base}/accounts", json={"label": "uploaded", "fixture_bundle_id": bundle["id"]}
    ).json()
    assert account["source"] == "upload"
    check = acme.preflight(account)
    assert acme.queue(account, check["caller_account_id"]).status_code == 201
    acme.world.process_runs()
    runs = acme.viewer.get(f"{acme.base}/runs?account_id={account['id']}").json()
    assert runs[0]["status"] == "completed"


CANARY_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYCANARYKEY"  # gitleaks:allow (fake canary)


@pytest.mark.parametrize(
    ("raw", "status", "reason"),
    [
        (b"not json", 422, "not valid UTF-8 JSON"),
        (b"[" * 70 + b"]" * 70, 422, "depth"),
        (_s1(lambda d: d.update(description="a\u0000b")), 422, "NUL"),
        (_s1(lambda d: d["responses"].update({"iam:DeleteUser@x": [{}]})), 422, "not allowed"),
        (
            _s1(lambda d: d.update(description=f"aws_secret_access_key={CANARY_SECRET}")),
            422,
            "secret-shaped",
        ),
        (b" " * (5 * 1024 * 1024 + 1), 413, "5 MB"),
    ],
    ids=["not json", "deep", "nul", "write op", "secret", "oversize"],
)
def test_malicious_uploads_are_rejected_and_nothing_is_stored(
    acme: Acme, raw: bytes, status: int, reason: str
) -> None:
    resp = _upload(acme.analyst, acme.base, raw)
    assert resp.status_code == status, resp.text
    assert reason in resp.json()["detail"]
    assert acme.viewer.get(f"{acme.base}/fixture-bundles").json() == []


def test_viewers_cannot_upload(acme: Acme) -> None:
    assert _upload(acme.viewer, acme.base, _s1()).status_code == 403


def test_secret_canary_never_reaches_the_database_or_logs(
    acme: Acme, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    raw = _s1(lambda d: d.update(description=f"SecretAccessKey: {CANARY_SECRET}"))
    assert _upload(acme.analyst, acme.base, raw).status_code == 422
    acme.world.fixture_run(acme.analyst, acme.workspace.id, S1)
    with acme.world.database.session_factory() as db:
        tables = db.scalars(
            text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
        ).all()
        for table in tables:
            assert re.fullmatch(r"[a-z_]+", table), table  # names come from pg_catalog
            rows = db.execute(
                # Table names come from pg_catalog and were validated above.
                # nosemgrep: python.sqlalchemy.security.audit.avoid-sqlalchemy-text.avoid-sqlalchemy-text  # noqa: E501
                text(f'SELECT row_to_json(t)::text FROM "{table}" t')  # noqa: S608
            ).scalars()
            dump = "\n".join(rows)
            assert CANARY_SECRET not in dump, table
            # Full access key IDs are never stored anywhere (only last 4 + HMAC).
            assert "AKIAOPSBOB111EXAMPLE" not in dump, table
    assert CANARY_SECRET not in caplog.text


# --- account removal (ADR-009) ---------------------------------------------------------------


def test_account_removal_previews_cascades_and_keeps_audit(acme: Acme) -> None:
    run = acme.world.fixture_run(acme.analyst, acme.workspace.id, S1)
    url = f"{acme.base}/accounts/{run['account_id']}"
    assert acme.analyst.post(f"{url}/delete-preview").status_code == 403  # owners only
    preview = acme.owner.post(f"{url}/delete-preview").json()
    impact = preview["impact"]
    assert impact["analysis_runs"] == 1 and impact["snapshots"] == 1
    assert impact["inventory_items"] == sum(run["inventory_counts"].values())
    assert impact["collection_calls"] == len(run["calls"])
    assert preview["confirm_with"] == "111122223333"
    body = {"confirm_token": preview["confirm_token"], "confirm": "444455556666"}
    assert acme.owner.delete(url, json=body).status_code == 422
    body["confirm"] = "111122223333"
    assert acme.owner.delete(url, json=body).status_code == 204
    assert acme.viewer.get(url).status_code == 404
    assert acme.viewer.get(f"{acme.base}/runs/{run['id']}").status_code == 404
    with acme.world.database.session_factory() as db:
        actions = set(
            db.scalars(
                select(AuditEvent.action).where(AuditEvent.workspace_id == acme.workspace.id)
            )
        )
        items = db.scalar(text("SELECT count(*) FROM inventory_items"))
    assert {"run.queue", "run.completed", "account.delete_previewed", "account.remove"} <= actions
    assert items == 0


def test_a_new_run_invalidates_an_account_removal_preview(acme: Acme) -> None:
    run = acme.world.fixture_run(acme.analyst, acme.workspace.id, S1)
    url = f"{acme.base}/accounts/{run['account_id']}"
    preview = acme.owner.post(f"{url}/delete-preview").json()
    account = {"id": run["account_id"]}
    acme.preflight(account)
    assert acme.queue(account, "111122223333").status_code == 201  # impact changes
    body = {"confirm_token": preview["confirm_token"], "confirm": "111122223333"}
    assert acme.owner.delete(url, json=body).status_code == 409


# --- rate limit and worker ------------------------------------------------------------------


def test_run_starts_are_rate_limited_per_workspace(acme: Acme) -> None:
    acme.world.app.state.settings = acme.world.app.state.settings.model_copy(
        update={"runs_per_hour_per_workspace": 2}
    )
    for n in range(2):
        acme.world.fixture_run(acme.analyst, acme.workspace.id, S1, label=f"a{n}")
    account = acme.register(label="third")
    acme.preflight(account)
    assert acme.queue(account, "111122223333").status_code == 429


def test_orphaned_running_runs_are_failed_on_startup(acme: Acme) -> None:
    account = acme.register()
    acme.preflight(account)
    run = acme.queue(account, "111122223333").json()
    with acme.world.database.session_factory() as db:
        db.execute(update(AnalysisRun).values(status="running"))
        db.commit()
        assert run_service.recover_orphans(db) == 1
        row = db.get(AnalysisRun, run["id"])
        assert row is not None and (row.status, row.failure_reason) == (
            "failed",
            "worker_restarted",
        )
