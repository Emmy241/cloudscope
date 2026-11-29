"""ReadOnlySession: the only way CloudScope creates AWS clients (ADR-003, layer L3).

* A botocore handler on `before-parameter-build` refuses any (service, operation) not on the
  session's allowlist. It fires before parameters are built, before signing and before any
  network I/O, so a forbidden call never leaves the process, even if a future code change
  calls it by name.
* Clients come only from `client()`: a fixed set of services, a static region allowlist, fixed
  retry and timeout configuration. There is no way to pass `endpoint_url` or a custom config.
* Instance metadata is never consulted (`AWS_EC2_METADATA_DISABLED` is forced for the process).
"""

from __future__ import annotations

import os
from collections.abc import Callable
from typing import Any

import boto3
from botocore.config import Config

ALLOWED_SERVICES = frozenset({"iam", "s3", "s3control", "cloudtrail", "sts"})
ALLOWED_REGIONS = frozenset(
    {
        "us-east-1",
        "us-east-2",
        "us-west-1",
        "us-west-2",
        "ca-central-1",
        "eu-west-1",
        "eu-west-2",
        "eu-west-3",
        "eu-central-1",
        "eu-north-1",
        "eu-south-1",
        "ap-south-1",
        "ap-southeast-1",
        "ap-southeast-2",
        "ap-northeast-1",
        "ap-northeast-2",
        "sa-east-1",
    }
)
CLIENT_CONFIG = Config(
    retries={"total_max_attempts": 5, "mode": "adaptive"},
    connect_timeout=5,
    read_timeout=15,
    user_agent_extra="cloudscope-readonly",
    max_pool_connections=4,
)


class ReadOnlyViolationError(RuntimeError):
    """A call outside the read-only allowlist was attempted. Raised before signing."""


def _guard(allowed: frozenset[tuple[str, str]]) -> Callable[..., None]:
    def handler(model: Any = None, **_: Any) -> None:
        service = model.service_model.service_name if model is not None else "?"
        name = model.name if model is not None else "?"
        if (service, name) not in allowed:
            raise ReadOnlyViolationError(f"{service}:{name} is not on the read-only allowlist")

    return handler


class ReadOnlySession:
    def __init__(
        self,
        allowed: frozenset[tuple[str, str]],
        *,
        credentials: dict[str, str] | None = None,
        register_guard: bool = True,
    ) -> None:
        os.environ["AWS_EC2_METADATA_DISABLED"] = "true"
        if credentials is None:
            # Operator-provided source identity (env or mounted profile; never metadata).
            self._session = boto3.session.Session()
        else:
            self._session = boto3.session.Session(
                aws_access_key_id=credentials["AccessKeyId"],
                aws_secret_access_key=credentials["SecretAccessKey"],
                aws_session_token=credentials["SessionToken"],
            )
        self.allowed = allowed
        self._clients: dict[tuple[str, str], Any] = {}
        if register_guard:
            events = self._session.events
            events.register("before-parameter-build", _guard(allowed), unique_id="cs-ro-guard")
            events.register("before-call", _guard(allowed), unique_id="cs-ro-guard-call")

    def client(self, service: str, region: str) -> Any:
        if service not in ALLOWED_SERVICES:
            raise ReadOnlyViolationError(f"service {service} is not allowed")
        if region not in ALLOWED_REGIONS:
            raise ReadOnlyViolationError(f"region {region} is not allowed")
        key = (service, region)
        if key not in self._clients:
            self._clients[key] = self._session.client(  # type: ignore[call-overload]
                service, region_name=region, config=CLIENT_CONFIG
            )
        return self._clients[key]
