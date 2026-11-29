"""Read-only by construction, layer L4 (ADR-003): the application code contains no AWS write
operation, no SDK use outside the collector's AWS package and no endpoint override. The guard
proves itself against planted violations, so a broken guard cannot pass silently."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.security import readonly_guard as guard

API = Path(__file__).parents[2]
SAMPLES = Path(__file__).parent / "samples"


def _sample(name: str, *, in_sdk_package: bool = False) -> list[guard.Violation]:
    text = (SAMPLES / name).read_text(encoding="utf-8")
    return guard.check_source(text, name, in_sdk_package=in_sdk_package)


def test_application_code_is_read_only() -> None:
    violations, scanned = guard.check_tree(API / "app")
    assert scanned >= 10, "the guard scanned too few files; discovery is broken"
    assert violations == [], "\n".join(map(str, violations))


def test_sdk_imports_outside_the_aws_package_are_caught() -> None:
    found = _sample("sdk_import_outside_aws_package.sample")
    assert [(v.rule, v.line) for v in found] == [
        ("sdk-import", 2),
        ("sdk-import", 3),
        ("sdk-import", 4),
    ]


def test_sdk_imports_inside_the_aws_package_are_allowed() -> None:
    found = _sample("sdk_import_outside_aws_package.sample", in_sdk_package=True)
    assert found == []


def test_every_write_call_is_caught_direct_aliased_or_via_getattr() -> None:
    found = _sample("write_calls.sample")
    assert {v.rule for v in found} == {"write-call"}
    assert sorted(v.detail for v in found) == sorted(
        [
            ".delete_user",
            ".create_access_key",
            ".attach_role_policy",
            ".update_assume_role_policy",
            ".put_bucket_policy",
            ".upload_file",
            ".stop_logging",
            ".start_logging",
            ".invoke",
            ".tag_resource",
            ".untag_resource",
            "getattr(..., 'delete_bucket')",
            "getattr(..., 'modify_instance_attribute')",
        ]
    )


def test_endpoint_override_is_caught() -> None:
    assert [v.rule for v in _sample("endpoint_override.sample")] == ["endpoint-url"]


def test_boto3_resource_objects_are_caught() -> None:
    rules = [v.rule for v in _sample("sdk_resource.sample")]
    assert rules == ["sdk-import", "sdk-resource"]


def test_sdk_only_prefixes_apply_inside_the_aws_package() -> None:
    assert _sample("sdk_only_prefixes.sample") == []
    inside = _sample("sdk_only_prefixes.sample", in_sdk_package=True)
    assert sorted(v.detail for v in inside) == [
        ".add_user_to_group",
        ".copy_object",
        ".enable_mfa_device",
        ".generate_presigned_url",
        ".remove_user_from_group",
    ]


@pytest.mark.parametrize("in_sdk_package", [False, True])
def test_read_only_calls_and_ordinary_python_pass(in_sdk_package: bool) -> None:
    found = _sample("read_only_ok.sample", in_sdk_package=in_sdk_package)
    if in_sdk_package:
        # Inside the SDK package, add_ is a write prefix even on non-SDK objects.
        assert sorted(v.detail for v in found) == [".add_argument", ".add_middleware"]
    else:
        assert found == []


def test_the_allowlist_is_only_the_two_cookie_methods() -> None:
    """Our own helpers are renamed (register_user, not create_user); only framework methods
    that cannot be renamed are allowed, each with a reason."""
    assert set(guard.ALLOWED_METHODS) == {"set_cookie", "delete_cookie"}
    assert all("Starlette" in reason for reason in guard.ALLOWED_METHODS.values())


def test_the_allowlist_never_applies_inside_the_sdk_package() -> None:
    source = "def f(r):\n    r.set_cookie('a', 'b')\n    r.delete_cookie('a')\n"
    assert guard.check_source(source, "x.py") == []
    inside = guard.check_source(source, "x.py", in_sdk_package=True)
    assert [v.detail for v in inside] == [".set_cookie", ".delete_cookie"]


def test_a_guard_without_rules_would_fail_this_suite(monkeypatch: pytest.MonkeyPatch) -> None:
    """Mutation check: with the prefix list emptied, the planted write calls slip through,
    so the suite above depends on the rules rather than passing vacuously."""
    monkeypatch.setattr(guard, "WRITE_PREFIXES", ())
    remaining = {v.detail for v in _sample("write_calls.sample")}
    assert ".put_bucket_policy" not in remaining
    assert ".invoke" in remaining  # exact names are a separate rule
