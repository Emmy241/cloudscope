"""AWS mode end to end through the API and worker, against Stubber responses (no network,
no real credentials).

AC: account and role identity displayed before collection; arbitrary role assumption blocked
(operator allowlist, ARN validation); AWS mode off unless the operator enables it; temporary
credentials never stored."""

from __future__ import annotations

import logging
import re
from typing import Any

import pytest
from sqlalchemy import text

from app.models import WorkspaceRole
from app.services import accounts as account_service
from tests.aws_support import CANARY, ROLE_ARN, Harness, load
from tests.integration.conftest import World

pytestmark = pytest.mark.integration


class Aws:
    def __init__(self, world: World, monkeypatch: pytest.MonkeyPatch) -> None:
        self.world = world
        self.monkeypatch = monkeypatch
        self.owner = world.actor("alice")
        self.analyst = world.actor("dan")
        self.workspace = world.workspace("acme", self.owner.user)
        world.add_member(self.workspace, self.analyst.user, WorkspaceRole.ANALYST)
        self.base = f"/api/workspaces/{self.workspace.id}"

    def enable(self, allowlist: str = "111122223333") -> None:
        settings = self.world.app.state.settings
        self.world.app.state.settings = settings.model_copy(
            update={
                "aws_mode_enabled": True,
                "allowed_aws_account_ids": allowlist,
                "aws_source_account_id": "999988887777",
            }
        )

    def register(self, **overrides: Any) -> Any:
        body = {"label": "prod-read", "mode": "aws", "role_arn": ROLE_ARN, "regions": ["eu-west-1"]}
        body.update(overrides)
        return self.analyst.post(f"{self.base}/accounts", json=body)

    def stub(self, external_id: str, **kwargs: Any) -> Harness:
        harness = Harness(load("s1-passrole-escalation"), external_id=external_id, **kwargs)
        harness.build()
        self.monkeypatch.setattr(account_service, "AWS_SESSION_FACTORY", harness.factory)
        return harness


@pytest.fixture
def aws(world: World, monkeypatch: pytest.MonkeyPatch) -> Aws:
    return Aws(world, monkeypatch)


def test_aws_mode_is_off_unless_the_operator_enables_it(aws: Aws) -> None:
    resp = aws.register()
    assert resp.status_code == 409 and "disabled by the operator" in resp.json()["detail"]


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        ({"role_arn": "arn:aws:iam::444455556666:role/CloudScopeReadOnly"}, "allowlist"),
        ({"role_arn": "arn:aws:iam::111122223333:user/alice"}, "Role ARN"),
        ({"role_arn": "arn:aws:iam::1111:role/x"}, "Role ARN"),
        ({"role_arn": "arn:aws-cn:iam::111122223333:role/x"}, "Role ARN"),
        ({"role_arn": ""}, "Role ARN"),
        ({"regions": ["eu-west-1", "eu-west-1"]}, "regions"),
        ({"regions": []}, "regions"),
        ({"regions": ["cn-north-1"]}, "region"),
        ({"scenario_key": "s1-passrole-escalation"}, "not a scenario"),
    ],
)
def test_arbitrary_role_assumption_is_refused(
    aws: Aws, overrides: dict[str, Any], reason: str
) -> None:
    aws.enable()
    resp = aws.register(**overrides)
    assert resp.status_code == 422, resp.text
    assert reason in resp.json()["detail"]


def test_registration_shows_the_external_id_once(aws: Aws) -> None:
    aws.enable()
    created = aws.register().json()
    external_id = created["external_id"]
    assert re.fullmatch(r"cloudscope-[0-9a-f]{48}", external_id)
    assert created["aws_account_id"] == "111122223333" and created["mode"] == "aws"
    condition = created["trust_policy"]["Statement"][0]["Condition"]["StringEquals"]
    assert condition == {"sts:ExternalId": external_id}
    assert created["trust_policy"]["Statement"][0]["Principal"] == {
        "AWS": "arn:aws:iam::999988887777:root"
    }
    listed = aws.analyst.get(f"{aws.base}/accounts/{created['id']}").json()
    assert "external_id" not in listed and "trust_policy" not in listed
    assert listed["external_id_last4"] == external_id[-4:]
    with aws.world.database.session_factory() as db:
        dump = "\n".join(
            db.execute(text("SELECT row_to_json(c)::text FROM cloud_accounts c")).scalars()
        )
    assert external_id not in dump  # derived, never stored


def _preflight(aws: Aws, account: dict[str, Any]) -> dict[str, Any]:
    resp = aws.analyst.post(f"{aws.base}/accounts/{account['id']}/preflight")
    assert resp.status_code == 200, resp.text
    body: dict[str, Any] = resp.json()
    return body


def test_preflight_assumes_the_role_and_shows_the_real_identity(aws: Aws) -> None:
    aws.enable()
    account = aws.register().json()
    harness = aws.stub(account["external_id"], collection=False)
    check = _preflight(aws, account)
    assert check["status"] == "ok" and check["synthetic"] is False
    assert check["caller_account_id"] == "111122223333"
    assert check["caller_arn"].startswith("arn:aws:sts::111122223333:assumed-role/")
    assert check["alias"] == "acme-s1"
    harness.assert_all_consumed()


def test_a_preflight_identity_mismatch_refuses_the_run(aws: Aws) -> None:
    aws.enable()
    account = aws.register().json()
    aws.stub(account["external_id"], collection=False, caller_account="444455556666")
    check = _preflight(aws, account)
    assert check["status"] == "mismatch" and check["caller_account_id"] == "444455556666"
    run = aws.analyst.post(
        f"{aws.base}/accounts/{account['id']}/runs", json={"confirm_account_id": "444455556666"}
    )
    assert run.status_code == 409


def test_a_denied_assume_role_is_a_failed_preflight_with_its_code(aws: Aws) -> None:
    aws.enable()
    account = aws.register().json()
    aws.stub(account["external_id"], collection=False, assume_error="AccessDenied")
    check = _preflight(aws, account)
    assert (check["status"], check["error_code"]) == ("failed", "AccessDenied")


def test_preflight_refuses_when_the_operator_turns_aws_mode_off(aws: Aws) -> None:
    aws.enable()
    account = aws.register().json()
    aws.world.app.state.settings = aws.world.app.state.settings.model_copy(
        update={"aws_mode_enabled": False}
    )
    check = _preflight(aws, account)
    assert (check["status"], check["error_code"]) == ("failed", "AwsModeDisabled")


def test_an_aws_run_collects_and_never_stores_the_temporary_credentials(
    aws: Aws, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    aws.enable()
    account = aws.register().json()
    aws.stub(account["external_id"], collection=False)
    check = _preflight(aws, account)
    run = aws.analyst.post(
        f"{aws.base}/accounts/{account['id']}/runs",
        json={"confirm_account_id": check["caller_account_id"]},
    )
    assert run.status_code == 201, run.text
    harness = aws.stub(account["external_id"])
    aws.world.process_runs()
    harness.assert_all_consumed()
    detail = aws.analyst.get(f"{aws.base}/runs/{run.json()['id']}").json()
    assert detail["status"] == "completed" and detail["mode"] == "aws"
    assert detail["scope"]["synthetic"] is False
    assert detail["inventory_counts"]["role"] == 3
    with aws.world.database.session_factory() as db:
        tables = db.scalars(
            text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
        ).all()
        dump = ""
        for table in tables:
            assert re.fullmatch(r"[a-z_]+", table)
            dump += "\n".join(
                db.execute(
                    # nosemgrep: python.sqlalchemy.security.audit.avoid-sqlalchemy-text.avoid-sqlalchemy-text  # noqa: E501
                    text(f'SELECT row_to_json(t)::text FROM "{table}" t')  # noqa: S608
                ).scalars()
            )
    for secret in (*CANARY.values(), account["external_id"]):
        assert secret not in dump
        assert secret not in caplog.text


def test_a_run_fails_cleanly_when_aws_mode_was_turned_off(aws: Aws, world: World) -> None:
    aws.enable()
    account = aws.register().json()
    aws.stub(account["external_id"], collection=False)
    check = _preflight(aws, account)
    run = aws.analyst.post(
        f"{aws.base}/accounts/{account['id']}/runs",
        json={"confirm_account_id": check["caller_account_id"]},
    ).json()
    world.app.state.settings = world.app.state.settings.model_copy(
        update={"aws_mode_enabled": False}
    )
    world.process_runs()
    detail = aws.analyst.get(f"{aws.base}/runs/{run['id']}").json()
    assert (detail["status"], detail["failure_reason"]) == ("failed", "aws_mode_disabled")
