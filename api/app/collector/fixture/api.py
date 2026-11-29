"""FixtureCloudApi: replays a validated bundle through the `CloudApi` protocol. No network, no
credentials, no AWS SDK. Recorded errors are raised exactly as the AWS adapter would raise
them, so denied and throttled calls exercise the real coverage logic."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from app.collector.base import CallFailedError, Identity
from app.collector.fixture.bundle import Bundle
from app.collector.operations import OPERATIONS

NOT_RECORDED = "NotRecordedInFixture"


class FixtureCloudApi:
    def __init__(self, bundle: Bundle) -> None:
        self._bundle = bundle

    def identity(self) -> Identity:
        b = self._bundle
        return Identity(
            account_id=b.account_id,
            role_arn=b.role_arn,
            alias=b.alias,
            regions=b.regions,
            synthetic=True,
        )

    def pages(self, operation: str, target: str | None = None) -> Iterator[dict[str, Any]]:
        if operation not in OPERATIONS:
            raise CallFailedError("UnauthorizedOperation")
        key = (operation, target)
        code = self._bundle.errors.get(key)
        if code is not None:
            raise CallFailedError(code)
        pages = self._bundle.responses.get(key)
        if pages is None:
            # Not recorded is a coverage gap, never an empty answer (threat T8: a missing
            # GetBucketPolicy must not read as "no bucket policy").
            raise CallFailedError(NOT_RECORDED)
        yield from pages
