"""The `CloudApi` protocol shared by fixture mode and the AWS adapter (ADR-006): the collector
and normaliser run the same code whichever implementation answers."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol


@dataclass(frozen=True)
class Identity:
    """Who the collector is acting as, resolved before any collection (preflight)."""

    account_id: str
    role_arn: str
    alias: str | None
    regions: tuple[str, ...]
    synthetic: bool


class CallFailedError(Exception):
    """A call ended with an AWS error code. Messages are never kept: they can echo ARNs and
    parameters."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class CloudApi(Protocol):
    def identity(self) -> Identity: ...

    def pages(self, operation: str, target: str | None = None) -> Iterator[dict[str, Any]]:
        """Yield response pages for one call. Raises CallFailedError for an error code.
        `target` names the user, access key, bucket or trail the call is about."""
        ...


@dataclass
class CallRecord:
    operation: str
    target: str | None
    region: str | None
    outcome: str  # ok | denied | throttled | truncated | error
    pages: int = 0
    items: int = 0
    error_code: str | None = None
    absent: bool = False


@dataclass
class Collection:
    """Everything one run collected. Raw pages live in memory only and are never persisted."""

    identity: Identity
    collected_at: datetime
    raw: dict[tuple[str, str | None], list[dict[str, Any]]] = field(default_factory=dict)
    calls: list[CallRecord] = field(default_factory=list)

    def first(self, operation: str, target: str | None = None) -> dict[str, Any] | None:
        pages = self.raw.get((operation, target))
        return pages[0] if pages else None

    def all_pages(self, operation: str, target: str | None = None) -> list[dict[str, Any]]:
        return self.raw.get((operation, target), [])

    def outcome(self, operation: str, target: str | None = None) -> CallRecord | None:
        for call in self.calls:
            if call.operation == operation and call.target == target:
                return call
        return None
