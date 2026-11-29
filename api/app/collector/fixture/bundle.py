"""Fixture bundle validation (PLAN §1.9, threat T5). Bundles are untrusted: built-in scenarios go
through exactly the same checks as uploads.

A bundle holds recorded responses in boto3 response shape, so fixture mode runs the real
collector and normaliser (ADR-006):

    {"schema_version": "1.0", "scenario": "...", "title": "...", "description": "...",
     "identity": {"account_id", "role_arn", "alias", "regions"},
     "collected_at": "...",
     "responses": {"<service>:<Operation>[@<target>]": [page, ...]},
     "errors":    {"<service>:<Operation>[@<target>]": "<AWS error code>"}}

Errors raised here carry a safe reason only, never bundle content.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from app.collector.operations import KNOWN_ERROR_CODES, OPERATIONS
from app.domain.inventory.secrets import scan

MAX_BYTES = 5 * 1024 * 1024
MAX_DEPTH = 64
MAX_PAGES_PER_CALL = 200
MAX_PRINCIPALS = 5_000
MAX_POLICIES = 2_000
MAX_BUCKETS = 1_000
MAX_POLICY_BYTES = 64 * 1024
SCHEMA_VERSION = "1.0"

ACCOUNT_ID = re.compile(r"^\d{12}$")
ROLE_ARN = re.compile(r"^arn:aws:iam::\d{12}:role/[\w+=,.@/-]{1,512}$")
REGION = re.compile(r"^[a-z]{2}(-gov)?-[a-z]+-\d$")
KEY = re.compile(r"^(?P<op>[a-z0-9]+:[A-Za-z]+)(@(?P<target>[^\x00-\x1f]{1,256}))?$")
POLICY_FIELDS = ("PolicyDocument", "AssumeRolePolicyDocument", "Document")


class BundleError(ValueError):
    """The bundle is not acceptable. `reason` is safe to show and log."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class _Identity(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    account_id: str
    role_arn: str
    alias: str | None = Field(default=None, max_length=63)
    regions: list[str] = Field(min_length=1, max_length=4)

    @field_validator("account_id")
    @classmethod
    def _account(cls, v: str) -> str:
        if not ACCOUNT_ID.fullmatch(v):
            raise ValueError("must be a 12-digit account ID")
        return v

    @field_validator("role_arn")
    @classmethod
    def _arn(cls, v: str) -> str:
        if not ROLE_ARN.fullmatch(v):
            raise ValueError("must be an IAM role ARN")
        return v

    @field_validator("regions")
    @classmethod
    def _regions(cls, v: list[str]) -> list[str]:
        if any(not REGION.fullmatch(r) for r in v) or len(set(v)) != len(v):
            raise ValueError("must be distinct AWS region names")
        return v


class _Bundle(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: str
    scenario: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,63}$")
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=2000)
    identity: _Identity
    collected_at: datetime
    responses: dict[str, list[dict[str, Any]]]
    errors: dict[str, str] = Field(default_factory=dict)


@dataclass(frozen=True)
class Bundle:
    scenario: str
    title: str
    description: str
    account_id: str
    role_arn: str
    alias: str | None
    regions: tuple[str, ...]
    collected_at: datetime
    responses: dict[tuple[str, str | None], list[dict[str, Any]]]
    errors: dict[tuple[str, str | None], str]


def json_depth_exceeds(body: bytes, limit: int) -> bool:
    """Bracket nesting outside strings, scanned before any JSON parser sees the input."""
    depth = 0
    in_string = escaped = False
    for byte in body:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:
                escaped = True
            elif byte == 0x22:
                in_string = False
        elif byte == 0x22:
            in_string = True
        elif byte in (0x5B, 0x7B):
            depth += 1
            if depth > limit:
                return True
        elif byte in (0x5D, 0x7D):
            depth -= 1
    return False


def _reject_constant(name: str) -> Any:
    raise BundleError("invalid JSON number")


def _parse_key(key: str) -> tuple[str, str | None]:
    match = KEY.fullmatch(key)
    if match is None:
        raise BundleError("malformed response key")
    op_name, target = match.group("op"), match.group("target")
    operation = OPERATIONS.get(op_name)
    if operation is None:
        raise BundleError(f"operation not allowed: {op_name}")
    if (operation.target == "account") != (target is None):
        raise BundleError(f"wrong target for {op_name}")
    return op_name, target


def _policy_too_large(page: dict[str, Any]) -> bool:
    def walk(node: Any, depth: int = 0) -> bool:
        if depth > MAX_DEPTH:
            return True
        if isinstance(node, dict):
            for key, value in node.items():
                if key in POLICY_FIELDS and len(json.dumps(value)) > MAX_POLICY_BYTES:
                    return True
                if walk(value, depth + 1):
                    return True
        elif isinstance(node, list):
            return any(walk(v, depth + 1) for v in node)
        return False

    return walk(page)


def _counts(responses: dict[tuple[str, str | None], list[dict[str, Any]]]) -> tuple[int, int, int]:
    principals = policies = 0
    for page in responses.get(("iam:GetAccountAuthorizationDetails", None), []):
        for field in ("UserDetailList", "GroupDetailList", "RoleDetailList"):
            items = page.get(field, [])
            principals += len(items) if isinstance(items, list) else 0
        items = page.get("Policies", [])
        policies += len(items) if isinstance(items, list) else 0
    buckets = 0
    for page in responses.get(("s3:ListBuckets", None), []):
        items = page.get("Buckets", [])
        buckets += len(items) if isinstance(items, list) else 0
    return principals, policies, buckets


def validate_bytes(raw: bytes) -> Bundle:
    if len(raw) > MAX_BYTES:
        raise BundleError(f"bundle exceeds {MAX_BYTES // (1024 * 1024)} MB")
    if b"\x00" in raw or b"\\u0000" in raw:
        raise BundleError("bundle contains NUL characters")
    if json_depth_exceeds(raw, MAX_DEPTH):
        raise BundleError(f"bundle nesting exceeds depth {MAX_DEPTH}")
    try:
        data = json.loads(raw.decode("utf-8"), parse_constant=_reject_constant)
    except BundleError:
        raise
    except (UnicodeDecodeError, ValueError):
        raise BundleError("bundle is not valid UTF-8 JSON") from None
    return validate(data)


def validate(data: Any) -> Bundle:
    if not isinstance(data, dict):
        raise BundleError("bundle must be a JSON object")
    if data.get("schema_version") != SCHEMA_VERSION:
        raise BundleError(f"unsupported schema_version (expected {SCHEMA_VERSION})")
    try:
        model = _Bundle.model_validate(data)
    except ValidationError as exc:
        fields = sorted({".".join(str(p) for p in e["loc"][:2]) for e in exc.errors()})
        raise BundleError("invalid fields: " + ", ".join(fields[:10])) from None

    responses: dict[tuple[str, str | None], list[dict[str, Any]]] = {}
    for key, pages in model.responses.items():
        parsed = _parse_key(key)
        if len(pages) > MAX_PAGES_PER_CALL:
            raise BundleError(f"too many pages for {parsed[0]}")
        if any(_policy_too_large(page) for page in pages):
            raise BundleError(f"policy document over {MAX_POLICY_BYTES // 1024} KB")
        responses[parsed] = pages
    errors: dict[tuple[str, str | None], str] = {}
    for key, code in model.errors.items():
        parsed = _parse_key(key)
        if code not in KNOWN_ERROR_CODES:
            raise BundleError("unknown error code")
        if parsed in responses:
            raise BundleError(f"both a response and an error for {parsed[0]}")
        errors[parsed] = code

    principals, policies, buckets = _counts(responses)
    if principals > MAX_PRINCIPALS:
        raise BundleError(f"more than {MAX_PRINCIPALS} principals")
    if policies > MAX_POLICIES:
        raise BundleError(f"more than {MAX_POLICIES} managed policies")
    if buckets > MAX_BUCKETS:
        raise BundleError(f"more than {MAX_BUCKETS} buckets")

    hits = list(scan(data))
    if hits:
        kinds = sorted({h.kind for h in hits})
        raise BundleError("secret-shaped values found: " + ", ".join(kinds))

    identity = model.identity
    return Bundle(
        scenario=model.scenario,
        title=model.title,
        description=model.description,
        account_id=identity.account_id,
        role_arn=identity.role_arn,
        alias=identity.alias,
        regions=tuple(identity.regions),
        collected_at=model.collected_at,
        responses=responses,
        errors=errors,
    )
