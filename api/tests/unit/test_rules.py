"""Per-rule tests (PLAN M4 exit): each rule has positive, negative and `not_assessed` cases,
plus the registry introspection test that every rule has metadata and tests."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from app.domain.rules.base import GAAD, InventoryView, Item, RuleResult
from app.domain.rules.hygiene import StaleAccessKey, WeakPasswordPolicy
from app.domain.rules.iam import BroadTrust, RiskyPassRole, Rule, WildcardAdmin
from app.domain.rules.pack import RULES, pack_hash, run_pack, summary
from app.domain.rules.resources import BucketEncryption, InsufficientTrail, PublicBucket

ACCOUNT = "111122223333"
AS_OF = datetime(2026, 11, 29, tzinfo=UTC)
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
ALL_BPA = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}
NO_BPA = dict.fromkeys(ALL_BPA, False)
ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"


# --- builders --------------------------------------------------------------------------------


def doc(*statements: dict[str, Any]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def allow(action: Any, resource: Any = "*", **extra: Any) -> dict[str, Any]:
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


def deny(action: Any, resource: Any = "*", **extra: Any) -> dict[str, Any]:
    return {"Effect": "Deny", "Action": action, "Resource": resource, **extra}


def managed(arn: str, document: dict[str, Any] | None) -> Item:
    return Item("managed_policy", arn, arn, arn.rsplit("/", 1)[-1], {"document": document})


def _principal(
    kind: str,
    name: str,
    attached: list[str],
    inline: dict[str, dict[str, Any] | None],
    extra: dict[str, Any],
) -> list[Item]:
    arn = f"arn:aws:iam::{ACCOUNT}:{kind}/{name}"
    attrs = {"attached_policies": attached, "inline_policies": list(inline), **extra}
    items = [Item(kind, arn, arn, name, attrs)]
    for policy_name, document in inline.items():
        items.append(
            Item(
                "inline_policy",
                f"{arn}#{policy_name}",
                None,
                policy_name,
                {"principal_arn": arn, "principal_kind": kind, "document": document},
            )
        )
    return items


def user(
    name: str,
    attached: list[str] | None = None,
    inline: dict[str, dict[str, Any] | None] | None = None,
    groups: list[str] | None = None,
    boundary: str | None = None,
) -> list[Item]:
    return _principal(
        "user",
        name,
        attached or [],
        inline or {},
        {"groups": groups or [], "permissions_boundary": boundary},
    )


def group(name: str, inline: dict[str, dict[str, Any] | None]) -> list[Item]:
    return _principal("group", name, [], inline, {})


def trust(principal: Any, condition: dict[str, Any] | None = None) -> dict[str, Any]:
    statement: dict[str, Any] = {
        "Effect": "Allow",
        "Principal": principal,
        "Action": "sts:AssumeRole",
    }
    if condition:
        statement["Condition"] = condition
    return doc(statement)


def role(
    name: str,
    trust_policy: dict[str, Any] | None,
    attached: list[str] | None = None,
    inline: dict[str, dict[str, Any] | None] | None = None,
) -> list[Item]:
    return _principal(
        "role",
        name,
        attached or [],
        inline or {},
        {"trust_policy": trust_policy, "permissions_boundary": None},
    )


def bucket(
    name: str,
    *,
    bpa: dict[str, bool] | None = None,
    policy: dict[str, Any] | None = None,
    is_public: bool | None = False,
    acl: list[dict[str, Any]] | None = None,
    encryption: list[str] | None = None,
    sensitive: bool = False,
    gaps: list[str] | None = None,
) -> Item:
    return Item(
        "bucket",
        name,
        f"arn:aws:s3:::{name}",
        name,
        {
            "public_access_block": bpa,
            "policy": policy,
            "policy_is_public": is_public,
            "acl_grants": [] if acl is None else acl,
            "encryption": ["AES256"] if encryption is None else encryption,
            "sensitive": sensitive,
            "gaps": gaps or [],
        },
    )


def account_bpa(settings: dict[str, bool] | None, present: bool | None = True) -> Item:
    return Item(
        "account_bpa",
        "account",
        None,
        "Account S3 Block Public Access",
        {"present": present, "settings": settings or {}, "gaps": []},
    )


def trail(name: str = "main", **overrides: bool | None) -> Item:
    arn = f"arn:aws:cloudtrail:us-east-1:{ACCOUNT}:trail/{name}"
    attrs: dict[str, Any] = {
        "multi_region": True,
        "logging": True,
        "log_file_validation": True,
        "management_events": True,
        "gaps": [],
    }
    attrs.update(overrides)
    return Item("trail", arn, arn, name, attrs)


def key(
    user_name: str = "bob",
    *,
    status: str = "Active",
    created: str | None = "2026-10-01T00:00:00Z",
    last_used: str | None = "2026-11-20T00:00:00Z",
    gaps: list[str] | None = None,
) -> Item:
    return Item(
        "access_key",
        f"mac-{user_name}-{created}",
        None,
        "key",
        {
            "user": user_name,
            "last4": "WXYZ",
            "status": status,
            "created": created,
            "last_used": last_used,
            "gaps": gaps or [],
        },
    )


GOOD_PASSWORD = {
    "MinimumPasswordLength": 14,
    "RequireSymbols": True,
    "RequireNumbers": True,
    "RequireUppercaseCharacters": True,
    "RequireLowercaseCharacters": True,
    "PasswordReusePrevention": 24,
}


def password(settings: dict[str, Any] | None, present: bool | None = True) -> Item:
    return Item(
        "password_policy",
        "account",
        None,
        "Account password policy",
        {"present": present, "settings": settings or {}, "gaps": []},
    )


def view(*parts: Item | list[Item], calls: dict[str, str] | None = None) -> InventoryView:
    items: list[Item] = []
    for part in parts:
        items += part if isinstance(part, list) else [part]
    outcomes: dict[tuple[str, str | None], str] = {
        (GAAD, None): "ok",
        ("cloudtrail:DescribeTrails", None): "ok",
    }
    for operation, outcome in (calls or {}).items():
        outcomes[(operation, None)] = outcome
    return InventoryView(ACCOUNT, AS_OF, items, outcomes)


def outcomes(rule: Rule, v: InventoryView) -> dict[str, str]:
    return {r.subject_key: r.outcome for r in rule.evaluate(v)}


def only(rule: Rule, v: InventoryView, subject: str) -> RuleResult:
    matches = [r for r in rule.evaluate(v) if subject in r.subject_key]
    assert len(matches) == 1, matches
    return matches[0]


def arn(kind: str, name: str) -> str:
    return f"arn:aws:iam::{ACCOUNT}:{kind}/{name}"


# --- CS-IAM-001 ------------------------------------------------------------------------------


def test_cs_iam_001_finding_for_managed_admin_policy() -> None:
    v = view(managed(ADMIN, doc(allow("*"))), role("ops", trust({"Service": "x"}), [ADMIN]))
    result = only(WildcardAdmin(), v, "role/ops")
    assert result.outcome == "finding" and result.finding is not None
    assert result.finding.confidence == "high"
    assert result.finding.facts[0]["evidence"]["pointer"] == "/document/Statement/0"
    assert result.finding.facts[0]["evidence"]["source_operation"] == GAAD


def test_cs_iam_001_finding_through_a_group_names_the_path() -> None:
    v = view(group("admins", {"everything": doc(allow("*"))}), user("ci", groups=["admins"]))
    result = only(WildcardAdmin(), v, "user/ci")
    assert result.outcome == "finding" and result.finding is not None
    assert "group admins" in result.finding.facts[0]["text"]


def test_cs_iam_001_iam_star_counts_as_admin() -> None:
    v = view(user("u", inline={"p": doc(allow("IAM:*"))}))
    assert only(WildcardAdmin(), v, "user/u").outcome == "finding"


def test_cs_iam_001_scoped_policy_passes() -> None:
    v = view(user("u", inline={"p": doc(allow("s3:*"), allow("*", "arn:aws:s3:::b/*"))}))
    assert only(WildcardAdmin(), v, "user/u").outcome == "passed"


def test_cs_iam_001_explicit_deny_cancels_admin() -> None:
    v = view(user("u", inline={"p": doc(allow("*"), deny("iam:*"), deny("sts:*"))}))
    assert only(WildcardAdmin(), v, "user/u").outcome == "passed"


def test_cs_iam_001_conditional_admin_is_medium_and_boundary_is_low() -> None:
    conditional = allow("*", Condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}})
    v = view(
        user("mfa", inline={"p": doc(conditional)}),
        user("bounded", inline={"p": doc(allow("*"))}, boundary="arn:aws:iam::1:policy/b"),
    )
    mfa = only(WildcardAdmin(), v, "user/mfa").finding
    bounded = only(WildcardAdmin(), v, "user/bounded").finding
    assert mfa is not None and mfa.confidence == "medium"
    assert "aws:MultiFactorAuthPresent" in mfa.inferences[0]["assumptions"][1]
    assert bounded is not None and bounded.confidence == "low"


def test_cs_iam_001_not_assessed_when_a_document_is_missing() -> None:
    v = view(user("u", inline={"p": None}))
    result = only(WildcardAdmin(), v, "user/u")
    assert result.outcome == "not_assessed" and "not collected" in str(result.reason)


def test_cs_iam_001_not_assessed_when_gaad_denied() -> None:
    v = view(user("u"), calls={GAAD: "denied"})
    assert outcomes(WildcardAdmin(), v) == {"account": "not_assessed"}


# --- CS-IAM-002 ------------------------------------------------------------------------------


def _passrole_view(
    dev_policy: dict[str, Any] | None, service: str = "lambda.amazonaws.com"
) -> InventoryView:
    return view(
        managed(ADMIN, doc(allow("*"))),
        role("ops", trust({"Service": service}), [ADMIN]),
        user("dev", inline={"deploy": dev_policy}),
    )


LAMBDA = ["lambda:CreateFunction", "lambda:InvokeFunction"]


def test_cs_iam_002_finding_for_passrole_star_and_lambda() -> None:
    v = _passrole_view(doc(allow("iam:PassRole"), allow(LAMBDA)))
    result = only(RiskyPassRole(), v, "user/dev")
    assert result.outcome == "finding" and result.finding is not None
    finding = result.finding
    assert finding.severity == "critical" and finding.resource_arn == arn("role", "ops")
    texts = " ".join(f["text"] for f in finding.facts)
    assert "iam:PassRole" in texts and "lambda:CreateFunction" in texts
    assert finding.facts[-1]["evidence"]["pointer"] == "/trust_policy/Statement/0"


def test_cs_iam_002_passes_without_the_launch_action() -> None:
    v = _passrole_view(doc(allow("iam:PassRole"), allow("lambda:InvokeFunction")))
    assert only(RiskyPassRole(), v, "user/dev").outcome == "passed"


def test_cs_iam_002_passes_when_passrole_is_scoped_to_another_role() -> None:
    v = _passrole_view(doc(allow("iam:PassRole", arn("role", "app")), allow(LAMBDA)))
    assert only(RiskyPassRole(), v, "user/dev").outcome == "passed"


def test_cs_iam_002_passes_when_the_role_does_not_trust_that_service() -> None:
    v = _passrole_view(doc(allow("iam:PassRole"), allow(LAMBDA)), "ecs-tasks.amazonaws.com")
    assert only(RiskyPassRole(), v, "user/dev").outcome == "passed"


def test_cs_iam_002_ec2_path_is_detected() -> None:
    v = _passrole_view(doc(allow(["iam:PassRole", "ec2:RunInstances"])), "ec2.amazonaws.com")
    result = only(RiskyPassRole(), v, "user/dev")
    assert result.outcome == "finding" and result.finding is not None
    assert result.finding.discriminator == "ec2.amazonaws.com"


def test_cs_iam_002_conditional_passrole_lowers_confidence() -> None:
    scoped = allow(
        "iam:PassRole", Condition={"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}
    )
    v = _passrole_view(doc(scoped, allow(LAMBDA)))
    finding = only(RiskyPassRole(), v, "user/dev").finding
    assert finding is not None and finding.confidence == "medium"


def test_cs_iam_002_not_assessed_when_documents_missing() -> None:
    v = _passrole_view(None)
    assert only(RiskyPassRole(), v, "user/dev").outcome == "not_assessed"


def test_cs_iam_002_not_assessed_when_gaad_denied() -> None:
    v = view(user("u"), calls={GAAD: "throttled"})
    assert outcomes(RiskyPassRole(), v) == {"account": "not_assessed"}


# --- CS-IAM-003 ------------------------------------------------------------------------------


def test_cs_iam_003_external_account_without_external_id_is_high() -> None:
    v = view(role("vendor", trust({"AWS": "arn:aws:iam::444455556666:root"})))
    result = only(BroadTrust(), v, "role/vendor")
    assert result.outcome == "finding" and result.finding is not None
    assert result.finding.severity == "high"
    assert result.finding.facts[0]["evidence"]["pointer"] == "/trust_policy/Statement/0"


def test_cs_iam_003_principal_star_is_critical() -> None:
    v = view(role("open", trust("*")))
    finding = only(BroadTrust(), v, "role/open").finding
    assert finding is not None and finding.severity == "critical"


def test_cs_iam_003_star_limited_by_org_condition_is_medium() -> None:
    v = view(role("org", trust({"AWS": "*"}, {"StringEquals": {"aws:PrincipalOrgID": "o-x"}})))
    finding = only(BroadTrust(), v, "role/org").finding
    assert finding is not None and (finding.severity, finding.confidence) == ("medium", "medium")


def test_cs_iam_003_external_id_mitigates() -> None:
    v = view(
        role(
            "vendor",
            trust(
                {"AWS": "arn:aws:iam::444455556666:root"}, {"StringEquals": {"sts:ExternalId": "x"}}
            ),
        )
    )
    assert only(BroadTrust(), v, "role/vendor").outcome == "passed"


def test_cs_iam_003_own_account_root_only_matters_for_admin_roles() -> None:
    own = trust({"AWS": f"arn:aws:iam::{ACCOUNT}:root"})
    v = view(managed(ADMIN, doc(allow("*"))), role("admin", own, [ADMIN]), role("reader", own))
    assert only(BroadTrust(), v, "role/admin").outcome == "finding"
    assert only(BroadTrust(), v, "role/reader").outcome == "passed"


def test_cs_iam_003_service_trust_passes() -> None:
    v = view(role("fn", trust({"Service": "lambda.amazonaws.com"})))
    assert only(BroadTrust(), v, "role/fn").outcome == "passed"


def test_cs_iam_003_not_assessed_without_trust_policy() -> None:
    v = view(role("unknown", None))
    assert only(BroadTrust(), v, "role/unknown").outcome == "not_assessed"


# --- CS-S3-001 -------------------------------------------------------------------------------

PUBLIC_POLICY = doc(
    {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}
)


def test_cs_s3_001_public_policy_without_bpa_is_high() -> None:
    v = view(account_bpa(NO_BPA), bucket("b", policy=PUBLIC_POLICY, is_public=True))
    result = only(PublicBucket(), v, "b")
    assert result.outcome == "finding" and result.finding is not None
    assert (result.finding.severity, result.finding.confidence) == ("high", "high")
    pointers = [f["evidence"]["pointer"] for f in result.finding.facts]
    assert "/policy/Statement/0" in pointers


def test_cs_s3_001_sensitive_public_bucket_is_critical() -> None:
    v = view(account_bpa(NO_BPA), bucket("b", policy=PUBLIC_POLICY, sensitive=True))
    finding = only(PublicBucket(), v, "b").finding
    assert finding is not None and finding.severity == "critical"


def test_cs_s3_001_public_acl_grant() -> None:
    acl = [{"grantee_type": "Group", "grantee_uri": ALL_USERS, "permission": "WRITE"}]
    v = view(account_bpa(NO_BPA), bucket("b", acl=acl))
    finding = only(PublicBucket(), v, "b").finding
    assert finding is not None and "read or write" in finding.inferences[0]["text"]


def test_cs_s3_001_ignore_public_acls_neutralises_acl_grant_only() -> None:
    acl = [{"grantee_type": "Group", "grantee_uri": ALL_USERS, "permission": "READ"}]
    partial = {**NO_BPA, "IgnorePublicAcls": True}
    v = view(account_bpa(partial), bucket("b", acl=acl))
    finding = only(PublicBucket(), v, "b").finding
    assert finding is not None and finding.severity == "low"  # exposure not blocked


def test_cs_s3_001_account_bpa_on_passes_even_with_public_policy() -> None:
    v = view(account_bpa(ALL_BPA), bucket("b", policy=PUBLIC_POLICY, is_public=True))
    assert only(PublicBucket(), v, "b").outcome == "passed"


def test_cs_s3_001_bucket_bpa_on_passes() -> None:
    v = view(account_bpa(NO_BPA), bucket("b", bpa=ALL_BPA, policy=PUBLIC_POLICY))
    assert only(PublicBucket(), v, "b").outcome == "passed"


def test_cs_s3_001_no_grant_but_not_blocked_is_low() -> None:
    v = view(account_bpa(NO_BPA), bucket("b"))
    result = only(PublicBucket(), v, "b")
    assert result.finding is not None and result.finding.severity == "low"
    assert result.finding.discriminator == "not-blocked"


def test_cs_s3_001_conditional_public_policy_is_medium_confidence() -> None:
    statement = {
        "Effect": "Allow",
        "Principal": {"AWS": "*"},
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::b/*",
        "Condition": {"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}},
    }
    v = view(account_bpa(NO_BPA), bucket("b", policy=doc(statement)))
    finding = only(PublicBucket(), v, "b").finding
    assert finding is not None and finding.confidence == "medium"


def test_cs_s3_001_not_assessed_when_bpa_unknown() -> None:
    v = view(
        account_bpa(None, present=None),
        bucket("b", gaps=["s3:GetBucketPublicAccessBlock"]),
    )
    result = only(PublicBucket(), v, "b")
    assert result.outcome == "not_assessed" and "account and bucket" in str(result.reason)


def test_cs_s3_001_not_assessed_when_policy_unknown_and_not_blocked() -> None:
    v = view(
        account_bpa(NO_BPA),
        bucket("b", is_public=None, gaps=["s3:GetBucketPolicy", "s3:GetBucketPolicyStatus"]),
    )
    assert only(PublicBucket(), v, "b").outcome == "not_assessed"


# --- CS-S3-002 -------------------------------------------------------------------------------


def test_cs_s3_002_missing_configuration_is_low() -> None:
    finding = only(BucketEncryption(), view(bucket("plain", encryption=[])), "plain").finding
    assert finding is not None and finding.severity == "low"
    assert "since 2023" in finding.inferences[0]["assumptions"][0]


def test_cs_s3_002_configured_bucket_passes() -> None:
    v = view(bucket("kms", encryption=["aws:kms"]))
    assert outcomes(BucketEncryption(), v) == {"kms": "passed"}


def test_cs_s3_002_not_assessed_when_unanswered() -> None:
    unknown = Item("bucket", "u", "arn:aws:s3:::u", "u", {"encryption": None})
    assert outcomes(BucketEncryption(), view(unknown)) == {"u": "not_assessed"}


# --- CS-LOG-001 ------------------------------------------------------------------------------


def test_cs_log_001_good_trail_passes() -> None:
    v = view(trail("bad", multi_region=False), trail("good"))
    assert outcomes(InsufficientTrail(), v) == {"account": "passed"}


@pytest.mark.parametrize(
    ("field", "text"),
    [
        ("multi_region", "single-region"),
        ("logging", "not logging"),
        ("log_file_validation", "validation off"),
        ("management_events", "excludes management events"),
    ],
)
def test_cs_log_001_each_requirement_is_checked(field: str, text: str) -> None:
    failing = trail()
    failing.attributes[field] = False
    v = view(failing)
    result = only(InsufficientTrail(), v, "account")
    assert result.outcome == "finding" and result.finding is not None
    assert text in result.finding.facts[0]["text"]


def test_cs_log_001_no_trails_is_a_finding() -> None:
    result = only(InsufficientTrail(), view(), "account")
    assert result.finding is not None and "No trails" in result.finding.facts[0]["text"]


def test_cs_log_001_not_assessed_when_status_unknown() -> None:
    v = view(trail(management_events=None))
    assert only(InsufficientTrail(), v, "account").outcome == "not_assessed"


def test_cs_log_001_known_failure_beats_unknown() -> None:
    v = view(trail(multi_region=False, management_events=None))
    assert only(InsufficientTrail(), v, "account").outcome == "finding"


def test_cs_log_001_not_assessed_when_describe_denied() -> None:
    v = view(calls={"cloudtrail:DescribeTrails": "denied"})
    result = only(InsufficientTrail(), v, "account")
    assert result.outcome == "not_assessed" and "denied" in str(result.reason)


# --- CS-IAM-004 ------------------------------------------------------------------------------


def test_cs_iam_004_old_key_is_a_finding_measured_from_as_of() -> None:
    v = view(user("bob"), key(created="2025-10-25T00:00:00Z"))
    result = only(StaleAccessKey(), v, "mac-bob")
    assert result.outcome == "finding" and result.finding is not None
    assert "400 days" in result.finding.facts[0]["text"]
    assert result.finding.principal_arn == arn("user", "bob")
    assert "WXYZ" in result.finding.title


def test_cs_iam_004_unused_key_is_a_finding() -> None:
    v = view(key(created="2026-11-01T00:00:00Z", last_used="2026-05-01T00:00:00Z"))
    finding = only(StaleAccessKey(), v, "mac-bob").finding
    assert finding is not None and "last used 212 days ago" in finding.facts[0]["text"]


def test_cs_iam_004_recent_and_inactive_keys_pass() -> None:
    v = view(key("fresh"), key("old", status="Inactive", created="2020-01-01T00:00:00Z"))
    assert set(outcomes(StaleAccessKey(), v).values()) == {"passed"}


def test_cs_iam_004_not_assessed_when_last_use_unknown() -> None:
    v = view(key(last_used=None, gaps=["iam:GetAccessKeyLastUsed"]))
    assert only(StaleAccessKey(), v, "mac-bob").outcome == "not_assessed"


def test_cs_iam_004_old_key_is_a_finding_even_if_last_use_unknown() -> None:
    v = view(key(created="2024-01-01T00:00:00Z", gaps=["iam:GetAccessKeyLastUsed"]))
    assert only(StaleAccessKey(), v, "mac").outcome == "finding"


def test_cs_iam_004_full_key_id_never_appears() -> None:
    finding = only(StaleAccessKey(), view(key(created="2020-01-01T00:00:00Z")), "mac").finding
    assert finding is not None
    assert not re.search(r"AKIA[0-9A-Z]{16}", repr(finding))


# --- CS-ACCT-001 -----------------------------------------------------------------------------


def test_cs_acct_001_baseline_passes() -> None:
    assert outcomes(WeakPasswordPolicy(), view(password(GOOD_PASSWORD))) == {"account": "passed"}


def test_cs_acct_001_missing_policy_is_medium() -> None:
    finding = only(WeakPasswordPolicy(), view(password(None, present=False)), "account").finding
    assert finding is not None and finding.severity == "medium"


def test_cs_acct_001_weak_policy_lists_each_weakness() -> None:
    weak = {**GOOD_PASSWORD, "MinimumPasswordLength": 8, "RequireSymbols": False}
    finding = only(WeakPasswordPolicy(), view(password(weak)), "account").finding
    assert finding is not None and finding.severity == "low"
    assert "MinimumPasswordLength is 8" in finding.facts[0]["text"]
    assert "RequireSymbols is off" in finding.facts[0]["text"]


def test_cs_acct_001_not_assessed_when_not_collected() -> None:
    assert outcomes(WeakPasswordPolicy(), view(password(None, present=None))) == {
        "account": "not_assessed"
    }
    assert outcomes(WeakPasswordPolicy(), view()) == {"account": "not_assessed"}


# --- the pack --------------------------------------------------------------------------------


class _Broken(Rule):
    id = "CS-TST-999"

    def evaluate(self, view: InventoryView) -> list[RuleResult]:
        raise RuntimeError("boom")


def test_a_crashing_rule_yields_error_not_passed(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.domain.rules import pack

    monkeypatch.setattr(pack, "RULES", (_Broken(),))
    results = pack.run_pack(view())
    assert [(r.rule_id, r.outcome) for r in results] == [("CS-TST-999", "error")]


def test_pack_hash_is_stable_and_depends_on_versions(monkeypatch: pytest.MonkeyPatch) -> None:
    before = pack_hash()
    assert before == pack_hash() and len(before) == 64
    monkeypatch.setattr(WildcardAdmin, "version", "1.1")
    assert pack_hash() != before


def test_summary_counts_every_rule_even_with_no_results() -> None:
    counts = summary(run_pack(view()))
    assert set(counts) == {r.id for r in RULES}


def test_fingerprint_is_stable_and_ignores_text() -> None:
    v = view(account_bpa(NO_BPA), bucket("b", policy=PUBLIC_POLICY))
    first = only(PublicBucket(), v, "b").finding
    second = only(PublicBucket(), v, "b").finding
    assert first is not None and second is not None
    assert first.fingerprint == second.fingerprint
    second.title = "changed"
    assert first.fingerprint == second.fingerprint


# --- registry introspection ------------------------------------------------------------------

ID_PATTERN = re.compile(r"^CS-[A-Z][A-Z0-9]{1,3}-\d{3}$")
VERSION_PATTERN = re.compile(r"^\d+\.\d+$")
TESTS = Path(__file__).parents[1]


def test_every_rule_has_metadata_and_tests() -> None:
    corpus = "\n".join(p.read_text(encoding="utf-8") for p in TESTS.rglob("test_*.py"))
    ids = [rule.id for rule in RULES]
    assert len(ids) == len(set(ids)), "duplicate rule IDs"
    for rule in RULES:
        assert ID_PATTERN.match(rule.id), rule.id
        assert VERSION_PATTERN.match(rule.version), rule.id
        assert rule.title and len(rule.rationale) > 40, rule.id
        assert rule.evidence_fields, rule.id
        assert rule.remediation and rule.verification, rule.id
        assert rule.severity in ("info", "low", "medium", "high", "critical"), rule.id
        slug = rule.id.lower().replace("-", "_")
        for case in ("finding", "pass", "not_assessed"):
            pattern = rf"def test_{slug}_\w*" + (
                case if case != "finding" else r"(finding|critical|high|medium|low|detected)"
            )
            assert re.search(pattern, corpus), f"{rule.id} lacks a {case} test"
