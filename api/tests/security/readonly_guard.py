"""Static read-only guard (ADR-003, layer L4), shared by the tests that apply it to `app/` and
the self-tests that prove it catches planted violations.

Rules:
* `boto3` / `botocore` may be imported only inside `app/collector/aws/`.
* No method call, anywhere in `app/`, whose name starts with a write-style AWS SDK prefix,
  whether called directly (`client.put_bucket_policy(...)`) or through `getattr` with a constant.
* No `endpoint_url=` keyword anywhere (it would let collection be pointed at an arbitrary host).
* No `boto3.resource(...)`: resource objects expose write methods such as `.delete()`.

The guard is deliberately conservative: a false positive is fixed by renaming, never by an
allowlist entry for a write-style name.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path

# Banned everywhere in app/ (PLAN §1.4 L4).
WRITE_PREFIXES = (
    "put_",
    "create_",
    "delete_",
    "update_",
    "attach_",
    "detach_",
    "tag_",
    "untag_",
    "set_",
    "modify_",
    "upload_",
    "start_",
    "stop_",
)
# Also banned inside app/collector/aws/, where the SDK lives. Outside it these prefixes are
# ordinary Python (app.add_middleware, parser.add_argument) and the SDK cannot be imported.
SDK_ONLY_PREFIXES = (
    "add_",
    "remove_",
    "enable_",
    "disable_",
    "reset_",
    "restore_",
    "copy_",
    "generate_presigned",
)
WRITE_EXACT = frozenset({"invoke", "invoke_async"})
SDK_MODULES = ("boto3", "botocore")
SDK_PACKAGE = ("app", "collector", "aws")

# Third-party framework methods outside app/collector/aws/ that share a write-style prefix and
# cannot be renamed. Our own helpers are renamed instead. Each entry needs a reason, none is
# an AWS SDK operation, and the allowlist never applies inside the SDK package.
ALLOWED_METHODS: dict[str, str] = {
    "set_cookie": "Starlette Response API: issues the session cookie",
    "delete_cookie": "Starlette Response API: clears the session cookie on logout",
}


@dataclass(frozen=True)
class Violation:
    path: str
    line: int
    rule: str
    detail: str

    def __str__(self) -> str:
        return f"{self.path}:{self.line}: {self.rule}: {self.detail}"


def _is_write_name(name: str, in_sdk_package: bool) -> bool:
    if name in ALLOWED_METHODS and not in_sdk_package:
        return False
    if name in WRITE_EXACT or name.startswith(WRITE_PREFIXES):
        return True
    return in_sdk_package and name.startswith(SDK_ONLY_PREFIXES)


def _module_parts(path: Path, root: Path) -> tuple[str, ...]:
    return path.relative_to(root).with_suffix("").parts


class _Visitor(ast.NodeVisitor):
    def __init__(self, display: str, in_sdk_package: bool) -> None:
        self.display = display
        self.in_sdk_package = in_sdk_package
        self.violations: list[Violation] = []

    def _add(self, node: ast.AST, rule: str, detail: str) -> None:
        self.violations.append(Violation(self.display, getattr(node, "lineno", 0), rule, detail))

    def _check_import(self, node: ast.AST, module: str) -> None:
        top = module.split(".")[0]
        if top in SDK_MODULES and not self.in_sdk_package:
            self._add(node, "sdk-import", f"{module} imported outside app/collector/aws/")

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self._check_import(node, alias.name)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module and node.level == 0:
            self._check_import(node, node.module)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        if (
            isinstance(func, ast.Attribute)
            and func.attr == "resource"
            and isinstance(func.value, ast.Name)
            and func.value.id == "boto3"
        ):
            self._add(node, "sdk-resource", "boto3.resource(...) exposes write methods")
        if isinstance(func, ast.Name) and func.id == "getattr" and len(node.args) >= 2:
            name = node.args[1]
            if (
                isinstance(name, ast.Constant)
                and isinstance(name.value, str)
                and _is_write_name(name.value, self.in_sdk_package)
            ):
                self._add(node, "write-call", f"getattr(..., {name.value!r})")
        for keyword in node.keywords:
            if keyword.arg == "endpoint_url":
                self._add(node, "endpoint-url", "endpoint_url= is never allowed")
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        # Any read of a write-style attribute: a direct call, or an alias taken for later
        # (`fn = s3.delete_bucket`). Assigning to such an attribute is not an SDK call.
        if isinstance(node.ctx, ast.Load) and _is_write_name(node.attr, self.in_sdk_package):
            self._add(node, "write-call", f".{node.attr}")
        self.generic_visit(node)


def check_source(source: str, display: str, *, in_sdk_package: bool = False) -> list[Violation]:
    visitor = _Visitor(display, in_sdk_package)
    visitor.visit(ast.parse(source, filename=display))
    return visitor.violations


def check_tree(app_root: Path) -> tuple[list[Violation], int]:
    """Check every module under `app_root` (the `app` package directory). Returns the
    violations and the number of files scanned."""
    violations: list[Violation] = []
    scanned = 0
    for path in sorted(app_root.rglob("*.py")):
        parts = ("app", *_module_parts(path, app_root))
        in_sdk = parts[: len(SDK_PACKAGE)] == SDK_PACKAGE
        display = path.relative_to(app_root.parent).as_posix()
        violations += check_source(path.read_text(encoding="utf-8"), display, in_sdk_package=in_sdk)
        scanned += 1
    return violations, scanned
