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
}

FORBIDDEN_WORDS = re.compile(r"remediat|apply|fix|execute|mutate|terminate", re.IGNORECASE)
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
    for path in ("/api/findings/{id}/remediate", "/api/apply-fix", "/api/runs/{id}/execute"):
        assert FORBIDDEN_WORDS.search(path)
    assert not FORBIDDEN_WORDS.search("/api/workspaces/{workspace_id}/findings")
