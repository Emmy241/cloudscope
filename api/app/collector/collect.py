"""The collector: one bounded pass over the allowlisted operations through any `CloudApi`.

Every call is recorded with its outcome (PLAN §1.2, threat T8):
* `ok`        - answered; an "absent" error code (e.g. NoSuchBucketPolicy) is a fact, so it is
                 `ok` with `absent=True`
* `denied`    - AccessDenied: a coverage gap, never a pass
* `throttled` - throttling that outlasted retries: a coverage gap
* `truncated` - stopped at the page cap: partial data, flagged
* `error`     - anything else, including a call a fixture did not record

Targets (users, keys, buckets, trails) are discovered only from earlier answers, so a failed
parent call leaves its children uncollected and visibly so.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from typing import Any

from app.collector.base import CallFailedError, CallRecord, CloudApi, Collection
from app.collector.operations import DENIED_CODES, OPERATIONS, THROTTLED_CODES

MAX_PAGES = 100
COLLECTOR_VERSION = "1.0.0"

# The list in each response page that holds the call's items (for counts).
_ITEMS: dict[str, tuple[str, ...]] = {
    "iam:ListAccountAliases": ("AccountAliases",),
    "iam:GetAccountAuthorizationDetails": (
        "UserDetailList",
        "GroupDetailList",
        "RoleDetailList",
        "Policies",
    ),
    "iam:ListAccessKeys": ("AccessKeyMetadata",),
    "s3:ListBuckets": ("Buckets",),
    "cloudtrail:DescribeTrails": ("trailList",),
    "cloudtrail:GetEventSelectors": ("EventSelectors", "AdvancedEventSelectors"),
    "s3:GetBucketTagging": ("TagSet",),
}


_MORE_MARKERS = ("Marker", "NextMarker", "NextToken", "NextContinuationToken", "ContinuationToken")


def _has_more(page: dict[str, Any]) -> bool:
    """AWS pagination markers: IAM uses IsTruncated + Marker, others NextToken and similar."""
    return page.get("IsTruncated") is True or any(page.get(m) for m in _MORE_MARKERS)


def _count(operation: str, page: dict[str, Any]) -> int:
    fields = _ITEMS.get(operation)
    if fields is None:
        return 1 if page else 0
    return sum(len(page[f]) for f in fields if isinstance(page.get(f), list))


class Collector:
    def __init__(self, api: CloudApi, now: Callable[[], datetime]) -> None:
        self.api = api
        identity = api.identity()
        self.region = identity.regions[0]
        self.collection = Collection(identity=identity, collected_at=now())

    def call(self, operation: str, target: str | None = None) -> list[dict[str, Any]]:
        """Run one call; return its pages (empty on any failure)."""
        op = OPERATIONS[operation]
        region = self.region if op.service in ("cloudtrail", "s3control") else None
        record = CallRecord(operation=operation, target=target, region=region, outcome="ok")
        pages: list[dict[str, Any]] = []
        try:
            for page in self.api.pages(operation, target):
                pages.append(page)
                record.items += _count(operation, page)
                if len(pages) >= MAX_PAGES:
                    # Stop *before* requesting another page; the page's own continuation
                    # marker says whether anything was left uncollected.
                    if _has_more(page):
                        record.outcome = "truncated"
                    break
        except CallFailedError as exc:
            if exc.code in op.absent_codes:
                record.absent = True
                record.error_code = exc.code
            elif exc.code in DENIED_CODES:
                record.outcome, record.error_code = "denied", exc.code
            elif exc.code in THROTTLED_CODES:
                record.outcome, record.error_code = "throttled", exc.code
            else:
                record.outcome, record.error_code = "error", exc.code
            pages = []
        record.pages = len(pages)
        self.collection.calls.append(record)
        if pages:
            self.collection.raw[(operation, target)] = pages
        return pages

    def run(self) -> Collection:
        self.call("iam:ListAccountAliases")
        details = self.call("iam:GetAccountAuthorizationDetails")
        users = [
            u["UserName"]
            for page in details
            for u in page.get("UserDetailList", [])
            if isinstance(u, dict) and isinstance(u.get("UserName"), str)
        ]
        for user in users:
            for page in self.call("iam:ListAccessKeys", user):
                for key in page.get("AccessKeyMetadata", []):
                    if isinstance(key, dict) and isinstance(key.get("AccessKeyId"), str):
                        self.call("iam:GetAccessKeyLastUsed", key["AccessKeyId"])
        self.call("iam:GetAccountPasswordPolicy")
        self.call("s3control:GetPublicAccessBlock")
        buckets = [
            b["Name"]
            for page in self.call("s3:ListBuckets")
            for b in page.get("Buckets", [])
            if isinstance(b, dict) and isinstance(b.get("Name"), str)
        ]
        for bucket in buckets:
            for operation in (
                "s3:GetBucketLocation",
                "s3:GetBucketPublicAccessBlock",
                "s3:GetBucketPolicyStatus",
                "s3:GetBucketPolicy",
                "s3:GetBucketAcl",
                "s3:GetBucketEncryption",
                "s3:GetBucketTagging",
            ):
                self.call(operation, bucket)
        trails = [
            t["TrailARN"]
            for page in self.call("cloudtrail:DescribeTrails")
            for t in page.get("trailList", [])
            if isinstance(t, dict) and isinstance(t.get("TrailARN"), str)
        ]
        for trail in trails:
            self.call("cloudtrail:GetTrailStatus", trail)
            self.call("cloudtrail:GetEventSelectors", trail)
        return self.collection


def collect(api: CloudApi, now: Callable[[], datetime]) -> Collection:
    return Collector(api, now).run()


def coverage(collection: Collection) -> dict[str, Any]:
    by_outcome: dict[str, int] = {}
    for call in collection.calls:
        by_outcome[call.outcome] = by_outcome.get(call.outcome, 0) + 1
    gaps = [c for c in collection.calls if c.outcome != "ok"]
    return {
        "calls": len(collection.calls),
        "by_outcome": dict(sorted(by_outcome.items())),
        "complete": not gaps,
        "gaps": [
            {
                "operation": c.operation,
                "target": c.target,
                "outcome": c.outcome,
                "code": c.error_code,
            }
            for c in gaps
        ],
    }
