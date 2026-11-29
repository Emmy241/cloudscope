# ADR-003: Read-only enforcement in depth

Status: Accepted (M0). Date: 2026-11-29.

## Context

The SPEC requires that CloudScope be read-only, and that no write or remediation operation exist in the MVP API. A single control is not enough, because each one has a known failure mode:
* A read-only IAM policy can be replaced by an over-privileged role.
* A code review can miss an aliased call.
* A route can be added later.
* A misconfigured network can expose the SDK to the internet.

## Decision

Six independent layers enforce read-only operation. Each one has its own test, and any layer alone prevents a write:

| Layer | Control | Milestone |
|---|---|---|
| L1 Credentials | The documented target-role policy lists explicit `Get*`/`List*`/`Describe*` actions only, with no wildcards. A test checks it against a curated deny list and against the adapter's operation allowlist. | M3 |
| L2 Session policy | `AssumeRole` always passes that same document as the inline session `Policy`, so effective permissions are the intersection. Sessions last 900 s. | M3 |
| L3 SDK hook | `ReadOnlySession` registers a botocore `before-call` handler that raises before signing for any operation not on the allowlist. Clients come only from a factory: no `endpoint_url`, and regions from a static list. | M3 |
| L4 Static | `boto3`/`botocore` may be imported only in `app/collector/aws/`. Write-style method names are banned. The AST guard flags any read of such an attribute (direct call, alias or `getattr` with a constant), as well as `endpoint_url=` and `boto3.resource`. | **M0** |
| L5 API surface | A route-inventory test classifies every route as `probe`, `read` or `app_write` (CloudScope's own records only). There is no classification for a cloud write. Paths and operation IDs may not contain remediate, apply, fix, execute, mutate or terminate. | **M0** |
| L6 Network | The default compose stack puts `api`, `db` and `migrate` on an `internal: true` network. AWS mode needs an explicit override file. | **M0** |

**Proving the guards themselves:**
* The AST guard runs against planted violation samples (`api/tests/security/samples/*.sample`), and each sample must produce exactly its expected violations.
* A mutation test shows the planted write calls slip through when the prefix list is emptied.
* The Semgrep rules carry annotated self-tests (`.semgrep/readonly.py`), run with `semgrep --test` in CI.
* The network check has a positive control (the API must reach `db:5432`), so "blocked" cannot come from a broken probe.

## Consequences

* A non-AWS helper whose name starts with a banned prefix has to be renamed (M1: `create_user` became `register_user`).
* Third-party methods that can't be renamed may be allowed with a reason, outside the SDK package only. As of M1 there are exactly two: Starlette's `set_cookie` and `delete_cookie`, for the session cookie. A test pins that list, and another proves the allowance never applies inside `app/collector/aws/`. The Semgrep rule excludes the same two names, matched exactly.
* Prefixes such as `add_`/`remove_`/`enable_` are banned only inside `app/collector/aws/`. Elsewhere they are ordinary Python, and the SDK can't be imported there anyway.
* Static analysis can't see every dynamic dispatch, such as `getattr` with a computed name. L3 (the runtime hook) and L1/L2 (credentials) cover that.
