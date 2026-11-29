"""The policy evaluator table (PLAN M4: at least 40 cases). Each row: statements, action,
resource, expected effect."""

from __future__ import annotations

from typing import Any

import pytest

from app.domain.policy.evaluator import Decision, evaluate, matches


def doc(*statements: dict[str, Any]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def allow(action: Any, resource: Any = "*", **extra: Any) -> dict[str, Any]:
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


def deny(action: Any, resource: Any = "*", **extra: Any) -> dict[str, Any]:
    return {"Effect": "Deny", "Action": action, "Resource": resource, **extra}


COND = {"Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}}
BUCKET = "arn:aws:s3:::customer-exports/*"

CASES: list[tuple[str, list[dict[str, Any]], str, str, str]] = [
    # --- wildcards and exact matches ---
    ("star allows everything", [allow("*")], "iam:CreateUser", "*", "allowed"),
    ("service star", [allow("s3:*")], "s3:GetObject", BUCKET, "allowed"),
    ("service star other service", [allow("s3:*")], "iam:CreateUser", "*", "not_applicable"),
    ("exact action", [allow("iam:PassRole")], "iam:PassRole", "*", "allowed"),
    ("action case-insensitive", [allow("IAM:passrole")], "iam:PassRole", "*", "allowed"),
    ("prefix star", [allow("iam:Get*")], "iam:GetUser", "*", "allowed"),
    ("prefix star no match", [allow("iam:Get*")], "iam:PutUserPolicy", "*", "not_applicable"),
    ("question mark", [allow("s3:GetObjec?")], "s3:GetObject", BUCKET, "allowed"),
    ("question mark too short", [allow("s3:GetObjec?")], "s3:GetObjec", BUCKET, "not_applicable"),
    (
        "action list",
        [allow(["lambda:CreateFunction", "lambda:InvokeFunction"])],
        "lambda:InvokeFunction",
        "*",
        "allowed",
    ),
    ("dots are literal", [allow("s3:Get.bject")], "s3:GetObject", BUCKET, "not_applicable"),
    ("regex chars literal", [allow("s3:Get(Object)")], "s3:GetObject", BUCKET, "not_applicable"),
    # --- resources ---
    ("resource star", [allow("s3:GetObject", "*")], "s3:GetObject", BUCKET, "allowed"),
    ("resource exact", [allow("s3:GetObject", BUCKET)], "s3:GetObject", BUCKET, "allowed"),
    (
        "resource other bucket",
        [allow("s3:GetObject", "arn:aws:s3:::other/*")],
        "s3:GetObject",
        BUCKET,
        "not_applicable",
    ),
    (
        "resource case-sensitive",
        [allow("s3:GetObject", "arn:aws:s3:::CUSTOMER-EXPORTS/*")],
        "s3:GetObject",
        BUCKET,
        "not_applicable",
    ),
    (
        "resource list",
        [allow("s3:GetObject", ["arn:aws:s3:::a/*", BUCKET])],
        "s3:GetObject",
        BUCKET,
        "allowed",
    ),
    (
        "role arn wildcard",
        [allow("iam:PassRole", "arn:aws:iam::111122223333:role/ops-*")],
        "iam:PassRole",
        "arn:aws:iam::111122223333:role/ops-automation",
        "allowed",
    ),
    (
        "role arn wildcard miss",
        [allow("iam:PassRole", "arn:aws:iam::111122223333:role/dev-*")],
        "iam:PassRole",
        "arn:aws:iam::111122223333:role/ops-automation",
        "not_applicable",
    ),
    # --- NotAction / NotResource ---
    (
        "NotAction allows others",
        [{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}],
        "s3:GetObject",
        BUCKET,
        "allowed",
    ),
    (
        "NotAction excludes",
        [{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}],
        "iam:CreateUser",
        "*",
        "not_applicable",
    ),
    (
        "NotAction list",
        [{"Effect": "Allow", "NotAction": ["iam:*", "sts:*"], "Resource": "*"}],
        "sts:AssumeRole",
        "*",
        "not_applicable",
    ),
    (
        "NotResource allows others",
        [{"Effect": "Allow", "Action": "s3:GetObject", "NotResource": "arn:aws:s3:::secret/*"}],
        "s3:GetObject",
        BUCKET,
        "allowed",
    ),
    (
        "NotResource excludes",
        [
            {
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "NotResource": "arn:aws:s3:::customer-exports/*",
            }
        ],
        "s3:GetObject",
        BUCKET,
        "not_applicable",
    ),
    (
        "NotAction deny",
        [allow("*"), {"Effect": "Deny", "NotAction": "s3:*", "Resource": "*"}],
        "iam:CreateUser",
        "*",
        "denied",
    ),
    (
        "NotAction deny spares",
        [allow("*"), {"Effect": "Deny", "NotAction": "s3:*", "Resource": "*"}],
        "s3:GetObject",
        BUCKET,
        "allowed",
    ),
    # --- explicit deny ---
    ("deny wins", [allow("*"), deny("iam:*")], "iam:CreateUser", "*", "denied"),
    ("deny other action", [allow("*"), deny("iam:CreateUser")], "iam:DeleteUser", "*", "allowed"),
    ("deny alone", [deny("*")], "s3:GetObject", BUCKET, "denied"),
    (
        "deny resource scoped",
        [allow("s3:*"), deny("s3:GetObject", BUCKET)],
        "s3:GetObject",
        "arn:aws:s3:::other/x",
        "allowed",
    ),
    ("star allows passrole", [allow("*")], "iam:PassRole", "*", "allowed"),
    # --- conditions ---
    ("conditional allow", [allow("iam:PassRole", **COND)], "iam:PassRole", "*", "conditional"),
    (
        "unconditional beats conditional",
        [allow("iam:PassRole", **COND), allow("iam:PassRole")],
        "iam:PassRole",
        "*",
        "allowed",
    ),
    (
        "conditional deny weakens",
        [allow("*"), deny("iam:*", **COND)],
        "iam:CreateUser",
        "*",
        "conditional",
    ),
    ("conditional deny no allow", [deny("iam:*", **COND)], "iam:CreateUser", "*", "not_applicable"),
    (
        "unconditional deny beats conditional allow",
        [allow("*", **COND), deny("*")],
        "iam:CreateUser",
        "*",
        "denied",
    ),
    # --- malformed and empty ---
    ("no statements", [], "iam:CreateUser", "*", "not_applicable"),
    (
        "missing Action",
        [{"Effect": "Allow", "Resource": "*"}],
        "iam:CreateUser",
        "*",
        "not_applicable",
    ),
    (
        "unknown effect",
        [{"Effect": "Maybe", "Action": "*", "Resource": "*"}],
        "iam:CreateUser",
        "*",
        "not_applicable",
    ),
    (
        "non-string action ignored",
        [{"Effect": "Allow", "Action": 7, "Resource": "*"}],
        "iam:CreateUser",
        "*",
        "not_applicable",
    ),
    (
        "mixed list with junk",
        [{"Effect": "Allow", "Action": ["iam:PassRole", 7, None], "Resource": "*"}],
        "iam:PassRole",
        "*",
        "allowed",
    ),
]


@pytest.mark.parametrize(
    ("statements", "action", "resource", "expected"),
    [c[1:] for c in CASES],
    ids=[c[0] for c in CASES],
)
def test_evaluator_table(
    statements: list[dict[str, Any]], action: str, resource: str, expected: str
) -> None:
    assert evaluate([("p", doc(*statements))], action, resource).effect == expected


def test_the_table_has_at_least_forty_cases() -> None:
    assert len(CASES) >= 40


def test_statement_object_instead_of_list() -> None:
    document = {"Version": "2012-10-17", "Statement": allow("iam:PassRole")}
    assert evaluate([("p", document)], "iam:PassRole").effect == "allowed"


def test_deny_in_another_document_still_wins() -> None:
    decision = evaluate([("a", doc(allow("*"))), ("b", doc(deny("iam:PassRole")))], "iam:PassRole")
    assert decision.effect == "denied"
    assert [(r.source, r.pointer) for r in decision.denies] == [("b", "/Statement/0")]


def test_evidence_cites_every_matching_allow_with_its_pointer_and_sid() -> None:
    decision = evaluate(
        [("p1", doc(allow("s3:Get*"), {"Sid": "Everything", **allow("*")}))], "s3:GetObject", BUCKET
    )
    assert [(r.source, r.pointer, r.sid) for r in decision.allows] == [
        ("p1", "/Statement/0", None),
        ("p1", "/Statement/1", "Everything"),
    ]


def test_conditional_answers_list_their_condition_keys() -> None:
    decision = evaluate(
        [("p", doc(allow("*", Condition={"StringEquals": {"aws:PrincipalOrgID": "o-1"}})))],
        "iam:CreateUser",
    )
    assert decision == Decision("conditional", decision.allows, (), ("aws:PrincipalOrgID",))


def test_none_document_is_ignored() -> None:
    assert evaluate([("p", None)], "iam:CreateUser").effect == "not_applicable"


@pytest.mark.parametrize(
    ("glob", "value", "ci", "expected"),
    [
        ("a*c", "abbbc", False, True),
        ("a?c", "abc", False, True),
        ("a?c", "ac", False, False),
        ("A*", "abc", True, True),
        ("A*", "abc", False, False),
        ("[ab]", "a", False, False),
    ],
)
def test_wildcard_matching(glob: str, value: str, ci: bool, expected: bool) -> None:
    assert matches(glob, value, case_insensitive=ci) is expected
