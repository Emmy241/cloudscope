"""Rule pack 1.0.0 (PLAN §1.7): the registry, its semantic version and a SHA-256 of the sorted
(id, version) pairs. Each run stores both, so a report states exactly which rules ran."""

from __future__ import annotations

import hashlib
import logging
from datetime import datetime

from app.collector.base import Collection
from app.domain.rules.base import InventoryView, Item, RuleResult, view_of
from app.domain.rules.hygiene import StaleAccessKey, WeakPasswordPolicy
from app.domain.rules.iam import BroadTrust, RiskyPassRole, Rule, WildcardAdmin
from app.domain.rules.resources import BucketEncryption, InsufficientTrail, PublicBucket

log = logging.getLogger("cloudscope.rules")

RULE_PACK_VERSION = "1.0.0"
RULES: tuple[Rule, ...] = (
    WildcardAdmin(),
    RiskyPassRole(),
    BroadTrust(),
    PublicBucket(),
    BucketEncryption(),
    InsufficientTrail(),
    StaleAccessKey(),
    WeakPasswordPolicy(),
)


def pack_hash() -> str:
    pairs = sorted(f"{r.id}@{r.version}" for r in RULES)
    return hashlib.sha256("\n".join(pairs).encode()).hexdigest()


def view_from_collection(
    collection: Collection, items: list[Item], as_of: datetime | None = None
) -> InventoryView:
    """`as_of` is the time hygiene rules measure age against: the collection time by default
    (for fixtures, the bundle's own `collected_at`, so results are deterministic)."""
    return view_of(
        collection.identity.account_id,
        as_of or collection.collected_at,
        items,
        [(c.operation, c.target, c.outcome) for c in collection.calls],
    )


def summary(results: list[RuleResult]) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {rule.id: {} for rule in RULES}
    for r in results:
        out[r.rule_id][r.outcome] = out[r.rule_id].get(r.outcome, 0) + 1
    return out


def run_pack(view: InventoryView) -> list[RuleResult]:
    """Every rule, every subject. A rule that crashes yields one `error` result, never a pass."""
    results: list[RuleResult] = []
    for rule in RULES:
        try:
            results += rule.evaluate(view)
        except Exception:
            log.exception("rule failed", extra={"rule_id": rule.id})
            results.append(RuleResult(rule.id, "account", "error", "The rule failed to run."))
    return results
