"""Read-only by construction, layer L5 (ADR-003): the API has no route that can change cloud
state. Every route must be listed here with its classification, so adding one is a reviewed
change; and no route may even be named like a remediation action.

Classifications:
* `probe`     - unauthenticated health/capability information
* `read`      - reads CloudScope's own records
* `app_write` - changes CloudScope's own records only (never a cloud account)
There is deliberately no classification for a cloud write.
"""

from __future__ import annotations

import re
from typing import Any, Literal

from fastapi.testclient import TestClient

Kind = Literal["probe", "read", "app_write"]

ROUTES: dict[tuple[str, str], Kind] = {
    ("GET", "/api/healthz"): "probe",
    ("GET", "/api/readyz"): "probe",
    ("GET", "/api/capabilities"): "probe",
    # M1: sessions, workspaces, members, audit
    ("POST", "/api/auth/login"): "app_write",
    ("POST", "/api/auth/logout"): "app_write",
    ("GET", "/api/auth/session"): "read",
    ("GET", "/api/workspaces"): "read",
    ("GET", "/api/workspaces/{workspace_id}"): "read",
    ("GET", "/api/workspaces/{workspace_id}/members"): "read",
    ("POST", "/api/workspaces/{workspace_id}/members"): "app_write",
    ("PATCH", "/api/workspaces/{workspace_id}/members/{user_id}"): "app_write",
    ("POST", "/api/workspaces/{workspace_id}/members/{user_id}/delete-preview"): "app_write",
    ("DELETE", "/api/workspaces/{workspace_id}/members/{user_id}"): "app_write",
    ("GET", "/api/workspaces/{workspace_id}/audit"): "read",
    # M2: scenarios, bundles, accounts (fixture mode), preflight, runs, inventory.
    # Preflight and runs read the (synthetic) source; nothing here writes to a cloud.
    ("GET", "/api/workspaces/{workspace_id}/scenarios"): "read",
    ("GET", "/api/workspaces/{workspace_id}/fixture-bundles"): "read",
    ("POST", "/api/workspaces/{workspace_id}/fixture-bundles"): "app_write",
    ("GET", "/api/workspaces/{workspace_id}/accounts"): "read",
    ("POST", "/api/workspaces/{workspace_id}/accounts"): "app_write",
    ("GET", "/api/workspaces/{workspace_id}/accounts/{account_id}"): "read",
    ("POST", "/api/workspaces/{workspace_id}/accounts/{account_id}/preflight"): "app_write",
    ("POST", "/api/workspaces/{workspace_id}/accounts/{account_id}/runs"): "app_write",
    ("POST", "/api/workspaces/{workspace_id}/accounts/{account_id}/delete-preview"): "app_write",
    ("DELETE", "/api/workspaces/{workspace_id}/accounts/{account_id}"): "app_write",
    ("GET", "/api/workspaces/{workspace_id}/runs"): "read",
    ("GET", "/api/workspaces/{workspace_id}/runs/{run_id}"): "read",
    ("GET", "/api/workspaces/{workspace_id}/runs/{run_id}/inventory"): "read",
    ("GET", "/api/workspaces/{workspace_id}/runs/{run_id}/inventory/{item_id}"): "read",
    # M4: findings, rule results and the rule pack, all read-only views of stored analysis.
    ("GET", "/api/workspaces/{workspace_id}/runs/{run_id}/findings"): "read",
    ("GET", "/api/workspaces/{workspace_id}/runs/{run_id}/findings/{finding_id}"): "read",
    ("GET", "/api/workspaces/{workspace_id}/runs/{run_id}/rule-results"): "read",
    ("GET", "/api/workspaces/{workspace_id}/rules"): "read",
    # M5: attack paths, read-only views of the stored graph.
    ("GET", "/api/workspaces/{workspace_id}/runs/{run_id}/attack-paths"): "read",
    ("GET", "/api/workspaces/{workspace_id}/runs/{run_id}/attack-paths/{path_id}"): "read",
    # M6: comparison and report export, built from stored rows (export writes an audit row).
    ("GET", "/api/workspaces/{workspace_id}/runs/{run_id}/compare"): "read",
    ("GET", "/api/workspaces/{workspace_id}/runs/{run_id}/report"): "read",
}

# Whole words (separated by / - _ { or a case change), so "fixture" is not "fix" while
# "apply-fix", "remediate" and "remediation" are all caught.
FORBIDDEN_WORDS = re.compile(
    r"(?<![a-z])(remediat[a-z]*|apply|fix|fixes|execute|mutate|terminate)(?![a-z])",
    re.IGNORECASE,
)
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def _mounted(client: TestClient) -> dict[tuple[str, str], dict[str, Any]]:
    """Every mounted operation, from the OpenAPI schema (which lists routes of nested
    routers too)."""
    paths = client.app.openapi()["paths"]  # type: ignore[attr-defined]
    return {
        (method.upper(), path): operation
        for path, operations in paths.items()
        for method, operation in operations.items()
    }


def test_every_route_is_classified(client: TestClient) -> None:
    mounted = set(_mounted(client))
    assert mounted, "no routes discovered; discovery is broken"
    assert mounted == set(ROUTES), (
        f"unclassified: {sorted(mounted - set(ROUTES))}; stale: {sorted(set(ROUTES) - mounted)}"
    )


def test_no_route_is_named_like_a_remediation(client: TestClient) -> None:
    for (method, path), operation in _mounted(client).items():
        for text in (path, operation.get("operationId", ""), operation.get("summary", "")):
            assert not FORBIDDEN_WORDS.search(text), (method, path, text)


def test_writes_only_touch_cloudscope_records() -> None:
    for (method, path), kind in ROUTES.items():
        if method in WRITE_METHODS:
            assert kind == "app_write", (method, path)
        if kind == "probe":
            assert method == "GET", (method, path)


def test_forbidden_word_check_works() -> None:
    for path in (
        "/api/findings/{id}/remediate",
        "/api/findings/{id}/remediation",
        "/api/apply-fix",
        "/api/runs/{id}/execute",
        "apply_fix_api_findings_post",
        "/api/fix",
    ):
        assert FORBIDDEN_WORDS.search(path), path
    for path in (
        "/api/workspaces/{workspace_id}/findings",
        "/api/workspaces/{workspace_id}/fixture-bundles",
        "upload_fixture_bundle_api_workspaces__workspace_id__fixture_bundles_post",
        "/api/fixed-assets",
    ):
        assert not FORBIDDEN_WORDS.search(path), path
