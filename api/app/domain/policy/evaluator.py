"""A small, conservative IAM policy evaluator (PLAN §1.6, ADR-007).

It answers one question: do these policy documents allow `action` on `resource`? Every answer
cites the exact statements behind it, so findings can show their evidence.

Supported: Allow/Deny; Action/NotAction and Resource/NotResource with `*` and `?` wildcards
(actions case-insensitive, resources case-sensitive); explicit Deny wins.

Conditions are *not* evaluated. A matching Allow that has a Condition gives `conditional`
(lower confidence, condition keys listed as assumptions). A matching Deny with a Condition
might not apply, so it does not cancel an Allow; it makes the answer `conditional` too.

Not modelled (listed in limitations and every report): SCPs, RCPs, permission boundaries
(callers lower confidence when one is present), session policies, NotPrincipal, and
service-specific authorisation quirks.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Literal

Effect = Literal["allowed", "conditional", "denied", "not_applicable"]


@dataclass(frozen=True)
class StatementRef:
    """Where a statement lives: `source` is the policy (ARN, inline key, trust or bucket
    policy) and `index` its position in the Statement list (JSON pointer /Statement/<i>)."""

    source: str
    index: int
    sid: str | None = None

    @property
    def pointer(self) -> str:
        return f"/Statement/{self.index}"


@dataclass(frozen=True)
class Decision:
    effect: Effect
    allows: tuple[StatementRef, ...] = ()
    denies: tuple[StatementRef, ...] = ()
    condition_keys: tuple[str, ...] = field(default=())

    @property
    def allowed(self) -> bool:
        return self.effect in ("allowed", "conditional")


@lru_cache(maxsize=4096)
def _pattern(glob: str, case_insensitive: bool) -> re.Pattern[str]:
    regex = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in glob)
    return re.compile(f"^{regex}$", re.IGNORECASE if case_insensitive else 0)


def matches(glob: str, value: str, *, case_insensitive: bool) -> bool:
    return bool(_pattern(glob, case_insensitive).match(value))


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    return []


def statements(document: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not isinstance(document, dict):
        return []
    raw = document.get("Statement", [])
    if isinstance(raw, dict):
        raw = [raw]
    return [s for s in raw if isinstance(s, dict)] if isinstance(raw, list) else []


def action_matches(statement: dict[str, Any], action: str) -> bool:
    if "Action" in statement:
        return any(matches(p, action, case_insensitive=True) for p in _as_list(statement["Action"]))
    if "NotAction" in statement:
        return not any(
            matches(p, action, case_insensitive=True) for p in _as_list(statement["NotAction"])
        )
    return False


def resource_matches(statement: dict[str, Any], resource: str) -> bool:
    if "Resource" in statement:
        return any(
            matches(p, resource, case_insensitive=False) for p in _as_list(statement["Resource"])
        )
    if "NotResource" in statement:
        return not any(
            matches(p, resource, case_insensitive=False) for p in _as_list(statement["NotResource"])
        )
    # Resource-based policies (trust, bucket) may omit Resource; the caller decides.
    return True


def condition_keys(statement: dict[str, Any]) -> list[str]:
    condition = statement.get("Condition")
    if not isinstance(condition, dict):
        return []
    keys: list[str] = []
    for operator_block in condition.values():
        if isinstance(operator_block, dict):
            keys += [str(k) for k in operator_block]
    return sorted(set(keys))


def evaluate(
    documents: Sequence[tuple[str, dict[str, Any] | None]], action: str, resource: str = "*"
) -> Decision:
    """Evaluate `action` on `resource` against (source, document) pairs."""
    allows: list[StatementRef] = []
    denies: list[StatementRef] = []
    conditional_denies: list[StatementRef] = []
    keys: set[str] = set()
    unconditional_allow = False
    for source, document in documents:
        for index, statement in enumerate(statements(document)):
            if not (action_matches(statement, action) and resource_matches(statement, resource)):
                continue
            ref = StatementRef(
                source,
                index,
                statement.get("Sid") if isinstance(statement.get("Sid"), str) else None,
            )
            conds = condition_keys(statement)
            effect = statement.get("Effect")
            if effect == "Deny":
                if conds:
                    conditional_denies.append(ref)
                    keys.update(conds)
                else:
                    denies.append(ref)
            elif effect == "Allow":
                allows.append(ref)
                if conds:
                    keys.update(conds)
                else:
                    unconditional_allow = True
    if denies:
        return Decision("denied", tuple(allows), tuple(denies))
    if not allows:
        return Decision("not_applicable")
    if unconditional_allow and not conditional_denies:
        return Decision("allowed", tuple(allows))
    return Decision("conditional", tuple(allows), tuple(conditional_denies), tuple(sorted(keys)))


def allows_any(
    documents: Sequence[tuple[str, dict[str, Any] | None]],
    actions: Iterable[str],
    resource: str = "*",
) -> dict[str, Decision]:
    return {a: evaluate(documents, a, resource) for a in actions}
