# CloudScope — Architecture & Implementation Plan

Status: **Plan accepted 2026-11-28 with all recommendations: fixture upload allowed; no AWS sandbox, so AWS mode is labelled "verified against test stubs only"; the hygiene rules are kept; remediation is prose plus example JSON. M0–M6 merged; M7 (release) complete locally (2026-11-29). M5 note: login profiles stay uncollected (§1.9), so users without an active key are assumed entry points, capped at medium confidence. ADR-005 amended: the ExternalId is derived rather than stored, because AssumeRole needs the full value on every run.**
Scope: the MVP defined in `SPEC.md`. Roadmap weeks 7–9.
Rule: build and test one milestone at a time, each on its own branch and PR, merged by the user once CI is green. A milestone is done only when its exit tests pass and its report has been written (files changed, behaviour, tests run, results, known gaps, next task).

Reuse: CloudScope copies APIShield's proven foundations rather than redesigning them: config, logging and redaction, middleware, sessions with CSRF, the authz dependency and matrix test, the append-only audit trail, the runtime DB role, the in-process worker, compose hardening and the CI workflow. These are **copied into the new repo and adapted** (prefix `CLOUDSCOPE_`, `project` → `workspace`). There is no shared package, because each portfolio repo has to stand on its own.

---

## 0. Goals and non-goals

### Goals
1. **Read-only by construction.** No code path, credential or API route can change a cloud resource, and tests and static analysis prove it (ADR-003).
2. **Works offline.** Synthetic fixture mode is the default and needs no AWS credentials or network. The demo and CI never touch a real cloud account.
3. **Explainable findings.** Every finding has a stable rule ID and version, a rationale, observed evidence with its source API call, any inferences labelled separately with their assumptions, a confidence level, remediation and verification steps.
4. **Typed attack paths.** Paths run from an identity to a resource, and every edge is marked *observed* or *inferred*. At least three synthetic scenarios have exact, tested explanations.
5. **Honest coverage.** Calls that were denied, throttled or truncated show up as coverage gaps. A gap is never shown as a pass.
6. **Snapshot comparison and reports** built only from stored records, with scope, timestamp, rule version and limitations.

### Non-goals (MVP)
* Any write, remediation or "fix it" action against a cloud account, including tagging.
* Multi-cloud (Azure, GCP), AWS Organizations, SCP evaluation or multi-account fan-out.
* Full IAM policy semantics. The evaluator is deliberately conservative and lists what it does not model (§1.6).
* Services beyond IAM, S3 configuration (never object contents) and CloudTrail status.
* Live CloudTrail event analysis, credential-report parsing, LLM summaries, automatic scheduling, SSO, a hosted demo.
* Claims of exhaustive detection, CIS or other certification, or production use.

---

## 1. Architecture

### 1.1 Containers (Docker Compose)

```
 browser
   │  localhost, cookie session + CSRF
   ▼
┌────────────┐  /api/*   ┌──────────────────────────────────────────┐      ┌────────────┐
│ web        │ ────────▶ │ api (FastAPI modular monolith)           │ ───▶ │ db         │
│ nginx-     │           │  routers → services → domain → repos     │      │ PostgreSQL │
│ unprivileged│          │  + in-process run worker (ADR-001)       │      │ 17         │
└────────────┘           │  collector ─┬─ FixtureCloudApi (default) │      └────────────┘
                         │             └─ AwsReadOnlyApi (opt-in)   │            ▲
                         └──────────────────────┬───────────────────┘            │ owner role
   network: app (internal: true)                │ only with the AWS override     │
   → default stack has NO internet egress       ▼                       ┌────────┴───┐
                                    network: aws-egress (override file) │ migrate    │
                                    sts / iam / s3 / cloudtrail         │ (one-shot) │
                                    *.amazonaws.com only                └────────────┘
```

* **Offline by default.** `docker-compose.yml` puts `api`, `db` and `migrate` on an `internal: true` network, so fixture mode cannot reach the internet. CI proves this. AWS mode needs the explicit override file `docker-compose.aws.yml`, which adds an egress network and mounts operator credentials read-only. It also requires `CLOUDSCOPE_AWS_MODE_ENABLED=true`.
* **No Redis or Celery.** Collection and analysis runs are bounded jobs handled by the same daemon-thread worker as APIShield (ADR-001). It claims `analysis_runs` rows with `FOR UPDATE SKIP LOCKED` and marks orphaned `running` rows `failed` (`worker_restarted`) on startup.
* **Container hardening** as in APIShield: non-root, read-only root filesystem, `cap_drop: ALL`, `no-new-privileges`, and only `web` publishes a port, on `127.0.0.1:8080`. `AWS_EC2_METADATA_DISABLED=true` is always set, so the SDK can never fall back to instance metadata.

### 1.2 Run pipeline

```
account (fixture | aws) ─▶ preflight: resolve identity (account ID, role ARN, region) ─▶ shown to user
   ─▶ typed confirmation of account ID ─▶ analysis_run (queued) + audit
worker:
   collect  CloudApi (Protocol) ── FixtureCloudApi: replays a validated scenario bundle
                                └─ AwsReadOnlyApi:  AssumeRole + session policy, allowlisted ops only
            bounded paginators, retries, per-call outcome ─▶ raw responses (in memory only)
   normalise ─▶ typed inventory (Pydantic StrictModel per kind) + secret-shape scan ─▶ snapshot
   analyse   ─▶ policy evaluator ─▶ rule pack vX.Y.Z ─▶ findings (facts + inferences)
   graph     ─▶ observed edges (inventory) + inferred edges (evaluator) ─▶ bounded path search
   persist   ─▶ snapshot, inventory_items, findings, graph, coverage, errors ─▶ completed | partial | failed
```

**Fixture and AWS share one code path.** Both implement the same `CloudApi` protocol. Scenario bundles are stored in **boto3 response shape**, so fixture mode runs the real collector and normaliser rather than a shortcut (ADR-006). The same bundles are the response data for the botocore `Stubber` contract tests of the AWS adapter.

### 1.3 Backend layers (`api/app/`)

| Layer | Responsibility |
|---|---|
| `routers/` + `schemas/` | HTTP surface; Pydantic v2 `StrictModel` (`extra="forbid"`, NUL rejected); no business logic |
| `services/` | Use cases: register account, preflight, start run, compare snapshots, build report, destructive-action preview/confirm |
| `collector/` | `CloudApi` protocol, `fixture/` (bundle loader and validator), `aws/` (**the only package allowed to import boto3 or botocore**), bounded pagination, outcome recording |
| `domain/inventory/` | Normaliser: raw responses → typed inventory items; secret-shape scanner |
| `domain/policy/` | Pure IAM policy evaluator (§1.6) |
| `domain/rules/` | Versioned rule classes, registry, rule-pack version |
| `domain/graph/` | Node and edge builder, bounded path search, path explanations |
| `domain/diff/` | Snapshot and finding comparison |
| `repositories/` | SQLAlchemy 2. Every workspace-owned query takes the `workspace_id` resolved from membership, never one supplied by the client. |
| `security/` | Sessions, CSRF, Argon2id, Origin allowlist, `require_workspace_role`, redaction, destructive-action tokens, rate limits |
| `audit/` | Append-only audit events, written in the same transaction as the action |
| `worker/` | Run worker (ADR-001) |

### 1.4 Read-only enforcement (defence in depth, ADR-003)

| Layer | Control | Proven by |
|---|---|---|
| L1 Credentials | The target role's documented policy (`docs/aws/cloudscope-readonly-policy.json`) lists **explicit** actions only, all `Get*`, `List*` or `Describe*`, with no wildcards. | `test_readonly_policy.py`: every action matches `^(iam|s3|cloudtrail):(Get|List|Describe)[A-Za-z]+$`; none is in a curated deny list of known write or data-access actions (`s3:GetObject`, `secretsmanager:*` and so on); the set equals the adapter allowlist mapped to IAM action names, with no extras either way |
| L2 Session policy | `AssumeRole` always passes that same document as the inline `Policy`, so the effective permissions are the **intersection**. Even an over-privileged target role yields read-only credentials. `DurationSeconds=900`. | Stubber test asserts the exact `Policy`, `ExternalId` and `DurationSeconds` parameters |
| L3 SDK hook | `ReadOnlySession` registers a botocore `before-call.*.*` handler that raises `ReadOnlyViolation` **before signing** for any `(service, operation)` not in `ALLOWED_OPERATIONS`. Clients are created only by the factory; `endpoint_url` and custom config cannot be set; regions come from a static allowlist. | `test_readonly_guard.py`: `iam.delete_user`, `s3.put_bucket_policy`, `cloudtrail.stop_logging` and others raise without network (socket-blocked); a mutation test removes the hook and expects the suite to fail |
| L4 Static | Semgrep custom rules (`.semgrep/readonly.yml`) plus an AST test: `boto3` and `botocore` may be imported only in `app/collector/aws/`, and client method calls there must match the allowlist. Prefixes such as `put_`, `create_`, `delete_`, `update_`, `attach_`, `detach_`, `tag_`, `untag_`, `set_`, `modify_`, `upload_`, `start_`, `stop_` and `invoke` are banned repo-wide. | CI `sast` job (fails the build) plus `test_static_readonly.py` |
| L5 API surface | No route can change cloud state. A route-inventory snapshot test fails if any route is added without being classified, and no route name or path contains `remediat`, `apply`, `fix` or `execute`. | `test_route_inventory.py` (it also feeds the authz matrix) |
| L6 Network | The default stack has no egress, and AWS mode is an explicit opt-in. | CI `containers` job: api cannot reach the internet |

**Allowlisted operations (complete MVP list):** `sts:GetCallerIdentity`, `sts:AssumeRole` (source session only), `iam:GetAccountAuthorizationDetails`, `iam:ListAccessKeys`, `iam:GetAccessKeyLastUsed`, `iam:GetAccountPasswordPolicy`, `iam:ListAccountAliases`, `s3:ListBuckets`, `s3:GetBucketLocation`, `s3:GetBucketPublicAccessBlock`, `s3:GetBucketPolicyStatus`, `s3:GetBucketPolicy`, `s3:GetBucketAcl`, `s3:GetBucketEncryption`, `s3control:GetPublicAccessBlock`, `cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus`, `cloudtrail:GetEventSelectors`, and **`s3:GetBucketTagging`** (added at M2: §1.8 targets buckets tagged `cloudscope:sensitive=true`, which needs the tags; only that one tag is ever kept, since other tag values are free text). No object reads, secrets, parameters or credential-report calls.

### 1.5 Credential model (ADR-005)

* **No stored AWS credentials.** CloudScope never accepts or stores access keys through the UI or API.
* **Source identity.** In AWS mode, the source identity comes from operator-mounted credentials (`~/.aws` read-only via the override, or env vars in a git-ignored `.env.aws`). Its documented policy (`docs/aws/source-identity-policy.json`) grants only `sts:AssumeRole` on the specific target role ARN.
* **Target role.** A workspace account stores `role_arn`, an `external_id` (generated by CloudScope, 32 random bytes, shown once for the trust policy) and up to 4 regions.
* **ARN validation.** The ARN must match `^arn:aws:iam::\d{12}:role/[\w+=,.@/-]{1,512}$`, and its account ID must be in the operator allowlist `CLOUDSCOPE_ALLOWED_AWS_ACCOUNT_IDS`. That allowlist lives in env only and cannot be widened from the UI. This blocks arbitrary role assumption.
* **Temporary credentials** live only in the worker's memory for one run, are never persisted, logged or audited, and are dropped when the run ends.
* **Identity before collection.**
  * `POST …/accounts/{id}/preflight` performs `AssumeRole` + `GetCallerIdentity` and returns the account ID, assumed-role ARN, region list and alias. In fixture mode it returns the bundle's synthetic identity, labelled *Synthetic*.
  * The result is stored with a 10-minute expiry. Starting a run requires a fresh preflight **and** the user typing the account ID.
  * If the account ID returned by the caller identity differs from the one registered, the run is refused.

### 1.6 Policy evaluator (ADR-007)

The evaluator is written in-house and kept pure and small, so each conclusion can cite the exact statement behind it.
* **Supported:** `Allow`/`Deny`; `Action`/`NotAction` and `Resource`/`NotResource` with `*`/`?` wildcards, matched case-insensitively for actions; explicit Deny wins; identity policies (managed, inline and group-inherited); role trust policies; S3 bucket policies and ACLs for public exposure.
* **Conditions** are not evaluated. A matching statement that has a `Condition` produces a **conditional** allow, which lowers confidence and lists the condition keys as an assumption. A trust `Condition` on `sts:ExternalId` or `aws:PrincipalOrgID` is recognised as mitigating.
* **Not modelled, listed in limitations and in every report:** SCPs, RCPs, permission boundaries (if one is present the confidence becomes low and the boundary is named), session policies, `NotPrincipal`, resource policies other than S3 and trust, and service-specific authorization quirks.
* **Output:** `Decision(allowed | conditional | denied | not_applicable, matched_statements=[EvidenceRef])`.

### 1.7 Rules (rule pack `1.0.0`)

Each rule is a class with `id`, `version`, `severity`, `rationale`, `evidence_fields`, `remediation`, `verification` and `evaluate(snapshot, evaluator) -> list[FindingDraft]`. The rule-pack version is a semver string plus a SHA-256 of the sorted `(id, version)` pairs. Each run stores both.

| ID | Detects | Observed evidence | Inference |
|---|---|---|---|
| `CS-IAM-001` | Wildcard admin: an `Allow` for `*` (or `<svc>:*` on IAM or STS) on `Resource: *` that reaches a principal directly or through a group | Policy ARN, statement pointer, attachment path | Principal is admin-equivalent (subject to boundaries and SCPs) |
| `CS-IAM-002` | Risky PassRole: `iam:PassRole` on a role, or on `*`, combined with a compute-launch action (`lambda:CreateFunction`+`InvokeFunction`, `ec2:RunInstances`, `cloudformation:CreateStack`, `glue:CreateDevEndpoint`), where the passable role is more privileged | Both statements, the passable role's trust for that service | Principal can gain the passed role's permissions |
| `CS-IAM-003` | Broad trust: `Principal: "*"` or `{"AWS":"*"}`; an external account with no `ExternalId` or org condition; the whole same account (`:root`) trusted for a privileged role | Trust statement pointer | Who can assume, and the conditions that remain |
| `CS-S3-001` | Public S3: account or bucket Block Public Access not fully on **and** (a policy `Principal *` allow with no condition, `PolicyStatus.IsPublic`, or an ACL grant to AllUsers or AuthenticatedUsers) | BPA flags at both levels, policy/ACL pointer | Anonymous read or write possible. With BPA off but no grant, the finding is `low`: "exposure not blocked". |
| `CS-S3-002` | Bucket default-encryption configuration missing or unreadable | `GetBucketEncryption` result or error | Limitation stated: AWS applies SSE-S3 by default to new objects |
| `CS-LOG-001` | CloudTrail insufficient: no multi-region trail that is logging, logging stopped, log-file validation off, or management events excluded | `DescribeTrails`, `GetTrailStatus`, `GetEventSelectors` | Account activity may go unrecorded |
| `CS-IAM-004` *(hygiene)* | Active access key older than 90 days, or unused for 90 days | Key metadata (last 4 characters, created, last used) | None |
| `CS-ACCT-001` *(hygiene)* | Password policy missing or weaker than the documented baseline | `GetAccountPasswordPolicy` result or `NoSuchEntity` | None |

**Rule outcomes:**
* Each rule produces one of `finding`, `passed`, `not_assessed` (a required input is missing from coverage, with the reason) or `error`.
* `not_assessed` is never counted as `passed`.

**Confidence:**
* `high`: unconditional, no boundary present.
* `medium`: conditions present that are not evaluated.
* `low`: a boundary is present, or inputs are partial.

### 1.8 Attack-path graph (ADR-008)

* **Nodes:**
  * `user`, `group` and `role`;
  * `policy`;
  * `bucket` and `trail`;
  * `external_principal`, which covers an external account, `*` or a service principal;
  * a synthetic `account_admin` capability node.
* **Observed edges**, read directly from collected documents: `MEMBER_OF`, `HAS_POLICY`, `TRUSTS` (role → principal in its trust policy) and `BUCKET_GRANTS` (bucket policy or ACL → principal).
* **Inferred edges**, from the evaluator: `CAN_ASSUME`, `CAN_PASS_ROLE_TO` (via a compute service), `ADMIN_EQUIVALENT`, `CAN_READ`/`CAN_WRITE` (to a bucket) and `PUBLIC_ACCESS`.
* **What every edge carries:**
  * its provenance (`observed` | `inferred`);
  * evidence refs (item ARN + JSON pointer + source operation + collection time);
  * for inferred edges, the producing rule and its assumptions;
  * a confidence level.
* **Path search** is a BFS from **entry points** to **targets**, with bounds of depth 6, at most 50 paths per run and at most 20,000 edges visited.
  * Entry points: users with an active key or console password, external principals, and `*`.
  * Targets: `account_admin`, and buckets tagged `cloudscope:sensitive=true` in fixtures or flagged by CS-S3-001.
  * A path's confidence is the minimum of its edge confidences. Its explanation is one sentence per step, generated from templates (no LLM).
* **Storage** is Postgres tables, with no graph database. The UI renders with `@xyflow/react` and a dagre layout. Every graph also has an **equivalent accessible step list and table**, so the graph is never the only way to read a path.

### 1.9 Synthetic scenarios (fixtures, `api/fixtures/scenarios/`)

All of them use AWS documentation account IDs (`111122223333` for the analysed account, `444455556666` for the external one), and all are labelled **Synthetic**. Each has a golden `expected.json` with findings, paths and coverage.

| Scenario | Story | Must produce |
|---|---|---|
| `s1-passrole-escalation` | `dev-alice` holds `iam:PassRole *` + `lambda:CreateFunction`/`InvokeFunction`. `ops-automation` trusts `lambda.amazonaws.com` and has AdministratorAccess. | CS-IAM-002; path `dev-alice → CAN_PASS_ROLE_TO(lambda) → ops-automation → ADMIN_EQUIVALENT → account_admin` with observed and inferred steps |
| `s2-external-trust` | `vendor-sync` trusts `arn:aws:iam::444455556666:root` with no ExternalId and can read the sensitive bucket `customer-exports`. | CS-IAM-003; path `external 444455556666 → CAN_ASSUME → vendor-sync → CAN_READ → customer-exports` |
| `s3-group-wildcard-stale-key` | `ci-legacy` has an active key 400 days old and belongs to group `legacy-admins`, whose inline policy is `*:*`. | CS-IAM-001 + CS-IAM-004; path `ci-legacy → MEMBER_OF → legacy-admins → ADMIN_EQUIVALENT → account_admin` |
| `s4-public-bucket-no-trail` | Account BPA off; `marketing-assets` has `Principal:*` `s3:GetObject`; the only trail is single-region with logging stopped. | CS-S3-001 (high), CS-LOG-001; path `* → PUBLIC_ACCESS → marketing-assets` |
| `s5-partial-coverage` | Same as s1, plus `GetBucketPolicy` AccessDenied on one bucket and an exhausted throttling retry on one call | Run `partial`; CS-S3-001 `not_assessed` for that bucket; collection errors listed |
| `s6-remediated` | s1–s4 with the fixes applied | No findings for the fixed issues. Comparison against s1–s4 shows them `resolved`. |

**Bundle format and validation:**
* Each bundle contains `schema_version`, `identity` (account, role ARN, regions), `collected_at`, `responses{operation → [pages]}` and `errors{operation[:key] → error code}`.
* Bundles are validated against a strict schema with these caps: 5 MB, depth 64, 5,000 principals, 2,000 policies, 1,000 buckets and 64 KB per policy document.
* Bundled scenarios are **treated as untrusted** and go through the same validator. Upload is open question Q1.

### 1.10 Secret-material controls

* **Never collected.** There are no calls that return secrets: no secret access keys, credential reports, login profiles, Secrets Manager, SSM or object reads.
* **Access keys.** Key IDs are stored as `last4` plus an HMAC-SHA256 (keyed with `CLOUDSCOPE_SECRET_KEY`) for diffing. The full ID is not stored.
* **Normaliser.** It copies an explicit field allowlist per kind (never `**raw`). Raw responses are never persisted.
* **Secret-shape scanner.** It runs over every normalised string before it is persisted. It looks for AWS secret keys (40-character base64 near key context), session tokens, PEM private keys, `AKIA`/`ASIA` IDs outside the key-metadata field, and JWTs.
  * In AWS mode, a hit is redacted (`[REDACTED:kind]`) and recorded as a collection warning.
  * In a fixture bundle, a hit rejects the whole bundle.
* **Redactor.** APIShield's redactor, extended with AWS patterns, covers logs, audit details, evidence and exports. A canary test seeds fake secret-shaped values into a fixture and greps the DB dump, logs and both report formats for them.

### 1.11 Destructive actions inside the app (ADR-009)

The destructive actions are: delete a cloud account (cascading to its runs, snapshots, findings and graph), delete an analysis run, and remove a workspace member. Audit rows are never deleted.

The protocol:
1. **Dry run.** `POST …/{resource}/delete-preview` returns the exact impact (row counts per type) and a `confirm_token`. The token is an HMAC over (user, resource, impact hash, expiry of 5 minutes). This step changes nothing and writes an audit row `*.delete_previewed`.
2. **Confirm.** `DELETE …/{resource}` requires the `confirm_token` plus a typed confirmation (the account ID or run number). The request is refused if the token is expired, belongs to another user or resource, or the impact has changed since the preview (409).
3. **Audit.** The deletion and its `*.deleted` audit row, with the counts, are written in the same transaction. Only owners can do this.

The UI shows a confirmation dialog with the preview counts and a typed-confirmation field.

### 1.12 Threat model summary (full version in `docs/threat-model.md` at M0)

Trust boundaries:
* **TB1** browser → web/api
* **TB2** api → PostgreSQL
* **TB3** api → AWS APIs (AWS mode only)
* **TB4** fixture bundle or cloud metadata → normaliser. Treated as untrusted content.

| # | Threat (SPEC) | Control |
|---|---|---|
| T1 | Accidental write action | L1–L6 in §1.4 |
| T2 | Credential leakage | No stored AWS keys; temporary credentials in memory only; redactor; `SecretStr`; config errors name the variable, never its value; `.env*` git-ignored; Gitleaks |
| T3 | Excessive permissions held by CloudScope | Explicit read-only policy, session-policy intersection, 15-minute sessions, source identity limited to `sts:AssumeRole` on one ARN |
| T4 | Arbitrary role assumption / confused deputy | Operator account allowlist, ARN regex, required ExternalId, preflight identity check, typed confirmation |
| T5 | Malicious fixture or cloud metadata (DoS, injection, XSS) | Strict schema and caps, depth and NUL checks, no I/O in the normaliser, text-only rendering, no `dangerouslySetInnerHTML`, Markdown escaping in reports, CSP |
| T6 | Secret material collected or stored | No secret-bearing calls, field allowlist, secret-shape scanner, key-ID hashing, canary tests |
| T7 | Incorrect inference shown as fact | Observed and inferred kept apart in the data model, API and UI; assumptions listed; confidence; golden scenario tests; limitations in every report |
| T8 | False assurance | `not_assessed` and coverage gaps shown in the UI; "no findings ≠ secure" banner; comparison marks items `not_reassessed` instead of `resolved` when coverage is missing |
| T9 | Cross-workspace access | `require_workspace_role`; non-members get 404 identical to a missing ID; repositories scoped by workspace; authz matrix across all routes; route-coverage guard |
| T10 | Session theft / CSRF / brute force / enumeration | Copied APIShield controls (ADR-002): HttpOnly SameSite=Strict cookie, HMAC CSRF, Origin allowlist, Argon2id, rate limits, identical 401s |
| T11 | Audit tampering / repudiation | Triggers plus the least-privilege runtime role (ADR-004) from M1, not retrofitted |
| T12 | Unbounded collection (cost, throttling, DoS) | Page and item caps, standard retries (5 attempts, adaptive), connect timeout 5 s and read timeout 15 s, run deadline 10 min, one active run per account, start rate limit of 10/hour per workspace |
| T13 | SSRF via endpoint override | No user-supplied `endpoint_url`; regions chosen from a static list; egress only in AWS mode |
| T14 | Accidental data loss in the app | Destructive-action protocol (§1.11) |
| T15 | Supply chain | SHA-pinned actions, digest-pinned images, lockfiles, Dependabot, OSV, Trivy |

### 1.13 Data model

| Table | Key columns / notes |
|---|---|
| `users`, `sessions` | Copied from APIShield |
| `workspaces` | `name`, `is_demo` (not client-settable) |
| `workspace_members` | `(workspace_id, user_id)` unique; `role: viewer < analyst < owner`; the last owner is protected |
| `cloud_accounts` | `workspace_id`, `label`, `mode: fixture\|aws`, `aws_account_id`, `role_arn` (aws), `external_id_hmac` + `external_id_last4` (the full value is shown once), `regions[]`, `scenario_key` (fixture), `created_by` |
| `preflight_checks` | `account_id`, resolved `caller_account_id`, `caller_arn`, `alias`, `regions`, `status`, `checked_at`, `expires_at` |
| `analysis_runs` | `account_id`, `number` (per account), `status: queued\|running\|completed\|partial\|failed\|cancelled`, `mode`, `scope_json` (account ID, role ARN, regions), `preflight_id`, `confirmed_by`, `rule_pack_version`, `rule_pack_hash`, `collector_version`, `started_at`/`finished_at` (timestamptz), `coverage_json`, `failure_reason` |
| `collection_calls` | `run_id`, `operation`, `region`, `target_key`, `outcome: ok\|denied\|throttled\|truncated\|error`, `pages`, `items`, `error_code` (no messages, which can echo ARNs and parameters) |
| `snapshots` | `run_id` (1:1), `schema_version`, `content_sha256`, `collected_at`, `counts_json` |
| `inventory_items` | `snapshot_id`, `kind: user\|group\|role\|managed_policy\|inline_policy\|access_key\|password_policy\|bucket\|account_bpa\|trail`, `arn`/`natural_key`, `name`, `attributes` (JSONB validated by the per-kind model), unique `(snapshot_id, kind, natural_key)` |
| `findings` | `run_id`, `rule_id`, `rule_version`, `severity`, `confidence`, `principal_arn`, `resource_arn`, `title`, `rationale`, `facts_json` (each with an evidence ref), `inferences_json` (with assumptions), `remediation`, `verification`, `fingerprint` = sha256(rule_id \| principal \| resource \| discriminator) |
| `rule_results` | `run_id`, `rule_id`, `subject_key`, `outcome`, `reason`. This records coverage per rule and subject. |
| `graph_nodes` / `graph_edges` | `run_id`, node `kind`/`key`/`label`; edge `kind`, `provenance`, `confidence`, `evidence_json`, `rule_id`, `assumptions_json` |
| `attack_paths` | `run_id`, `entry_node`, `target_node`, `steps_json` (ordered edge IDs + step text), `confidence`, `fingerprint` |
| `audit_events` | Copied: no FKs, append-only triggers, runtime role has INSERT/SELECT only |

---

## 2. Repository layout (standalone `cloudscope` repo)

```
cloudscope/
├─ CLAUDE.md  SPEC.md  CLAUDE_CODE_PROMPT.md  PLAN.md  README.md
├─ docs/  shared docs + threat-model.md architecture.md adr/ wireframes.md operator-guide.md
│         limitations.md case-study.md acceptance.md
│         aws/ cloudscope-readonly-policy.json source-identity-policy.json trust-policy.example.json aws-mode.md
├─ docker-compose.yml  docker-compose.aws.yml  .env.example  .gitignore (.env, .env.aws)
├─ .semgrep/readonly.yml
├─ api/
│  ├─ pyproject.toml uv.lock Dockerfile alembic.ini migrations/
│  ├─ app/ main.py config.py cli.py routers/ schemas/ services/ collector/{fixture,aws}/
│  │       domain/{inventory,policy,rules,graph,diff}/ repositories/ security/ audit/ worker/
│  ├─ fixtures/scenarios/<scenario>/{bundle.json,expected.json}
│  └─ tests/ unit/ integration/ security/ golden/
├─ web/ package.json pnpm-lock.yaml Dockerfile nginx.conf .nvmrc
│       src/{app,features/{overview,accounts,inventory,findings,paths,runs,reports,settings},components,api} e2e/
├─ scripts/demo.sh
└─ .github/ workflows/ci.yml  dependabot.yml
```

---

## 3. Milestones

Each milestone is a vertical slice covering the backend, a minimal UI where relevant, tests and docs. It opens with a plan review and closes with the milestone report. The authz matrix and the threat-model status column are updated in **every** milestone.

### M0 — Foundation and read-only guardrails *(week 7, days 1–2)*
**Scope:**
* Scaffold from APIShield patterns: a compose stack with `db`, `migrate`, `api` and `web`, on an internal-only network.
* Config, logging and the request pipeline: pydantic-settings fail-fast config (`CLOUDSCOPE_` prefix, AWS mode off by default); `/api/healthz` and `/api/readyz`; JSON logging with the redactor (AWS patterns added) and correlation IDs; security headers and CSP.
* Database: Alembic baseline, plus the owner/runtime role split (ADR-004) **from day one**.
* Static guardrails before any boto3 code exists: the `.semgrep/readonly.yml` rules and `test_static_readonly.py`, with self-tests that prove each rule catches a planted violation file in `tests/security/samples/`.
* CI: the full workflow (§5).
* Docs: `threat-model.md`, `architecture.md`, ADR-001 to ADR-005 drafted, and low-fi wireframes for all 8 nav sections.
* App shell: sidebar with the SPEC navigation, top-bar badge "Read-only · Synthetic".

**Exit tests:**
* Health and readiness pass and fail correctly, and config rejects bad values.
* Redactor tests include AWS key, secret and session-token shapes.
* The Semgrep and AST guards fail on the planted samples and pass on `app/`.
* CI proves the api container has no internet egress.
* `docker compose up` works from a clean clone, and CI is green.

→ *AC: clean clone (start)*

### M1 — Accounts, workspaces, isolation, audit *(week 7)*
**Scope:**
* Copy and adapt from APIShield: users (CLI-created, no signup), login/logout, sessions, CSRF, Origin allowlist, rate limits.
* Workspaces and memberships, using `require_workspace_role`.
* Audit events with triggers and the runtime role.
* The destructive-action protocol (§1.11), first applied to **member removal**.
* UI: login, workspace list and detail, members, audit timeline.

**Exit tests:**
* The authz matrix (`test_authz_matrix.py`) covers every workspace route × {anonymous, non-member, viewer, analyst, other-workspace owner, owner}, with an existence-oracle check and a route-coverage guard that fails on any unclassified route.
* CSRF missing or invalid → 403; the session rotates on login; the rate limit triggers; identical 401s.
* The runtime role cannot UPDATE, DELETE, TRUNCATE or disable triggers on audit (`test_db_roles.py`).
* Destructive-action tests: no token, wrong user, wrong resource, expired, or impact changed → refused; the audit row is present.

→ *AC: workspace authorization*

### M2 — Cloud accounts, fixture collection, normalised inventory *(week 7)*
**Scope:**
* `cloud_accounts` (fixture mode), with preflight returning the synthetic identity.
* The `CloudApi` protocol and `FixtureCloudApi`, plus the bundle validator (§1.9) and scenarios s1–s6 (their `expected.json` holds inventory counts only for now).
* Collector: bounded pagination and outcome recording (`collection_calls`), using fixture `errors` to simulate denied and throttled calls.
* Normaliser and secret-shape scanner; analysis runs and the worker (collection only); snapshots and inventory items.
* UI:
  * **Accounts** shows alias/ID, mode, role, regions and connection health.
  * **Analysis Runs** shows scope, time, coverage and collection errors.
  * **Inventory** is filterable, with principal detail (attached, inline and group policies, trust document as a code view).
* Account deletion goes through the destructive-action protocol.

**Exit tests:**
* Golden inventory counts for each scenario.
* Malformed, oversized, deep, NUL-containing or over-cap bundles are rejected with safe errors.
* A bundle containing a secret-shaped value is rejected, and the canary grep of the DB dump and logs is clean.
* s5 yields `partial` with the denied and throttled calls listed.
* Runs work with every `AWS_*` variable unset and sockets blocked.
* Matrix extended; account delete preview → confirm → cascade, with audit kept.

→ *AC: local fixture mode, secret material never stored (fixture side), account identity displayed*

### M3 — AWS read-only adapter *(week 7–8)*
**Scope:**
* `AwsReadOnlyApi`: `ReadOnlySession` (L3 hook), client factory (fixed config, region allowlist, no `endpoint_url`), and `AssumeRole` with the session policy, ExternalId and 900 s duration (L2).
* Validation: operator account allowlist and ARN validation.
* Preflight via `GetCallerIdentity`, with the identity-mismatch refusal and typed account-ID confirmation (also required in fixture mode, for consistency).
* Bounds: paginator caps, `standard` retries, timeouts and run deadline. `AccessDenied` maps to `denied` coverage, and throttling exhaustion maps to `throttled`.
* Docs: `docs/aws/` policies and `aws-mode.md`; `docker-compose.aws.yml`.
* UI: account registration form for AWS mode showing the ExternalId once and the trust-policy snippet; "AWS mode disabled by operator" state.

**Exit tests:**
* `test_readonly_guard.py` (every write-style operation raises before any network; mutation test on the hook).
* `test_readonly_policy.py` (explicit actions only, allowlist ↔ policy equality).
* Stubber contract tests driven by the scenario bundles: exact `AssumeRole` parameters, pagination across 3+ pages, cap truncation recorded, `AccessDenied` → `denied`, `Throttling` → retried then `throttled`.
* A non-allowlisted account or a malformed ARN is rejected.
* A preflight mismatch refuses the run, and a run without a fresh preflight and typed ID is refused.
* Temporary credentials never appear in the DB, logs or audit (canary credentials from the Stubber).

→ *AC: read-only permissions documented, identity before collection, paginated/bounded/throttling/denied, no write operation*

### M4 — Policy evaluator, rule engine, findings *(week 8)*
**Scope:**
* Policy evaluator (§1.6) and the rule registry with pack versioning.
* Rules CS-IAM-001/002/003, CS-S3-001/002 and CS-LOG-001, plus the hygiene rules CS-IAM-004 and CS-ACCT-001 (cut first if time is short).
* `rule_results` with `not_assessed`; findings stored with facts and inferences kept apart.
* UI:
  * **Findings** list, sortable and filterable by rule, severity, confidence and principal.
  * **Finding detail**: what happened / why it matters / observed evidence (with source call and timestamp) / inference + assumptions / affected principal and resource / remediation / verification.
  * **Rules page** under Settings: ID, version, rationale, evidence fields.
* Severity badges always carry a text label.

**Exit tests:**
* An evaluator unit table of at least 40 cases: wildcards, NotAction, NotResource, explicit Deny, conditional, boundary present.
* Each rule has positive, negative and `not_assessed` tests.
* Golden findings match `expected.json` exactly for s1–s6.
* `test_every_rule_has_metadata_and_tests`: a registry introspection test that fails if a rule lacks an ID or version pattern, rationale, evidence fields, or a test that references it.
* s4 detects the public bucket and the CloudTrail issues; s5 marks the denied bucket `not_assessed`, not `passed`.

→ *AC: rules with stable ID/version/rationale/evidence/tests, S3 + CloudTrail fixtures detected*

### M5 — Attack-path graph *(week 8)*
**Scope:**
* Graph builder (observed edges from inventory, inferred edges from the evaluator), bounded path search and templated step explanations.
* UI **Attack Paths**: a path list (entry → target, confidence, length), and a graph view (React Flow) with a typed-edge legend in which observed edges are solid and inferred ones dashed, with a text label and icon so the distinction never relies on colour alone.
* The **step list** is the accessible primary view. Each step links to its evidence or finding.

**Exit tests:**
* Golden paths for s1, s2, s3 and s4: the exact node sequence, edge kinds, provenance per edge and step text.
* s6 produces none of those paths.
* Bounds: a generated 2,000-principal fixture stays within the depth, path and edge caps and finishes in under 10 s.
* `test_observed_edges_have_source_operation` and `test_inferred_edges_have_rule_and_assumptions`.
* Vitest: the legend and step list render provenance as text; axe check on the page.

→ *AC: observed vs inferred distinct, ≥3 synthetic attack-path scenarios correctly explained*

### M6 — Snapshot comparison and reports *(week 9)*
**Scope:**
* Comparison between two runs of the same account:
  * **Findings** are classed by fingerprint as new / persisting / resolved / `not_reassessed`. An item counts as `resolved` only if the current run assessed the same rule and subject.
  * **Inventory** changes are reported as principals added, removed or changed, and policy document changes.
  * **Paths** are classed as new or resolved.
* Warnings appear for a different mode, rule-pack version or region scope.
* Reports: `report.json` and `report.md` built from stored rows. They carry scope (account ID, role ARN, regions, mode), collection timestamp (UTC with timezone), rule-pack version and hash, coverage and collection errors, findings, paths, the comparison if requested, the limitations section and the synthetic label.
* Report hygiene: an attachment download, Markdown escaping, `default-src 'none'` CSP, and a `report.exported` audit row.
* UI **Reports** page and **Overview**: every metric links to its records, and demo data is labelled.

**Exit tests:**
* Comparison s1 → s6 shows the expected `resolved` items; s1 → s5 shows `not_reassessed` for the denied bucket.
* Report numbers equal DB counts.
* The report states scope, timestamp, rule version and limitations (`test_report_contents.py`).
* A canary grep of both formats finds no secret-shaped values.
* Markdown injection from fixture strings is neutralised.

→ *AC: re-analysis supports snapshot comparison, reports include scope/timestamp/rule version/limitations*

### M7 — Release hardening *(end of week 9)*
**Scope:**
* Playwright journey: login → fixture account → preflight → confirm → run → finding detail → attack path → compare → export.
* Schemathesis on CloudScope's own API.
* All scanners green; Trivy over all images.
* Docs: operator guide (fixture and AWS mode), `limitations.md`, the case study (s1 PassRole escalation: attack → impact → mitigation → verification by the s6 comparison), screenshots, `docs/acceptance.md` with evidence links, and `scripts/demo.sh` verified from a fresh clone.
* Threat review: every threat is either Implemented with a test or listed as a limitation.
* **`finding-exchange v1` exporter:** export findings in the format ControlRoom owns (`controlroom/contracts/finding-exchange/v1/`), plus a schema-validation test against the vendored schema.

**Exit tests:**
* Every SPEC acceptance criterion is ticked with evidence.
* CI is green, including the `containers` job.

→ *AC: clean-clone Docker Compose demo*

---

## 4. Acceptance criteria → milestone map

| SPEC acceptance criterion | Milestone | Proving test(s) |
|---|---|---|
| Local fixture mode works without cloud credentials | M2 | `test_fixture_runs_need_no_aws_credentials_or_network` (AWS env unset, sockets blocked); CI `containers` job with no egress |
| AWS collection uses and documents read-only permissions | M3 | `test_readonly_policy.py`, `test_readonly_guard.py`, `docs/aws/` |
| Account and role identity displayed before collection | M2, M3 | `test_run_requires_a_fresh_preflight_and_the_typed_account_id`, `test_a_preflight_identity_mismatch_refuses_the_run`; Playwright |
| No write/remediation operation exists in MVP API | M0, M3 | `test_route_inventory.py`, Semgrep `readonly.yml`, `test_static_readonly.py` |
| Collection paginated, bounded, handles throttling/denied | M2, M3 | Stubber suite (`test_aws_adapter.py`), s5 scenario |
| Secret material never collected or stored | M2, M3 | Secret-shape rejection tests, canary greps of the DB dump, logs and reports |
| Every rule has stable ID, version, rationale, evidence fields, tests | M4 | `test_every_rule_has_metadata_and_tests`, per-rule tests |
| Observed facts distinct from inferred relationships | M4, M5 | Edge and fact provenance tests; UI legend test |
| ≥ 3 synthetic attack-path scenarios correctly explained | M5 | Golden paths s1–s4 (`test_attack_paths_golden.py`) |
| S3 public access and CloudTrail fixtures detected | M4 | s4 golden findings |
| Re-analysis supports snapshot comparison | M6 | `test_compare.py` (s1→s6, s1→s5) |
| Workspace authorization tested | M1 onward | `test_authz_matrix.py` with route-coverage guard |
| Reports include scope, timestamp, rule version, limitations | M6 | `test_report_contents.py` |
| Local Docker Compose demo runs from a clean clone | M0, M7 | `scripts/demo.sh` from a fresh clone; CI `containers` job |

Roadmap mapping:
* **Week 7** (collection) = M0–M3.
* **Week 8** (analysis) = M4–M5.
* **Week 9** (evidence) = M6–M7.

M3 straddles weeks 7 and 8 on purpose: the adapter is the riskiest security component, so it lands before the rules depend on it.

---

## 5. Testing strategy

* **Unit:** bundle validator limits, normaliser field allowlists, secret-shape scanner, policy evaluator table, every rule (positive, negative and `not_assessed`), graph builder and path search, diff logic, destructive-action tokens, redactor.
* **Golden:** each scenario's `expected.json` (inventory counts, findings, paths, coverage). Regenerating a golden file needs an explicit `--update-golden` flag, and the diff is reviewed in the PR.
* **Read-only security suite:** L1–L5 tests (§1.4), each a named regression test. The hook and the static guard are mutation-tested: removing either must break the suite.
* **AWS adapter contract:** botocore `Stubber` only, driven by bundle data. **No moto** (seeding it requires write calls, which would conflict with the static guard). **No live AWS in CI.**
* **Network guard:** `pytest-socket` blocks the network for every test except the Postgres socket, and `AWS_EC2_METADATA_DISABLED=true` plus an empty credential chain are set in conftest.
* **Integration** (pytest + httpx against real Postgres): full runs per scenario through the worker, authz on every route, DB-role grants, audit immutability, delete cascades that keep audit rows.
* **Negative authz matrix:** every route × 6 caller types, with an existence-oracle check, a no-mutation-on-denial check and a route-coverage guard.
* **Frontend (Vitest + Testing Library):** state components (loading, empty, no-results, error, forbidden, partial, stale); severity and provenance shown as text; confirmation dialog; no `dangerouslySetInnerHTML` or browser storage (ESLint rules); axe checks on the key pages.
* **Playwright:** the §M7 journey against the real stack through nginx.
* **Schemathesis:** fuzzes CloudScope's own OpenAPI schema with `not_a_server_error`, authenticated the same way as in APIShield.

---

## 6. CI plan (`.github/workflows/ci.yml`, adapted from APIShield)

`permissions: contents: read`; concurrency cancels superseded runs; actions are pinned by SHA and images by digest; no secrets anywhere in CI; Dependabot covers github-actions, pip (uv), npm (pnpm) and docker.

| Job | Steps |
|---|---|
| `api` | Postgres 17 service; `uv sync --frozen`; ruff check and format; `mypy --strict app tests` (with `boto3-stubs[iam,s3,s3control,sts,cloudtrail]`); `pytest` (unit, golden, security, integration). Env: no `AWS_*`, `AWS_EC2_METADATA_DISABLED=true`. |
| `web` | `pnpm install --frozen-lockfile`; Prettier check; ESLint (jsx-a11y, no-storage, no-dangerous-html); `tsc`; Vitest; build |
| `secrets` | Gitleaks over the full history |
| `sast` | Semgrep `p/python p/typescript p/react p/dockerfile p/secrets` **+ `.semgrep/readonly.yml`** (blocking) |
| `dependencies` | OSV-Scanner over `uv.lock` and `pnpm-lock.yaml` |
| `containers` | Throwaway `.env` from `.env.example` → `compose build/up` → readiness via nginx → **egress check: api cannot reach the internet** → runtime DB role refuses audit tampering → **check that the AWS mode route answers "disabled"** → seed demo → Playwright → Schemathesis → Trivy (HIGH/CRITICAL, fixable) on the api and web images → `down -v` |

The APIShield `target-lab` job is dropped; CloudScope has no target service.

---

## 7. ADR candidates

| ADR | Decision (recommended) |
|---|---|
| 001 | In-process run worker thread with durable run state in Postgres; no Celery or Redis (copied from APIShield) |
| 002 | Server-side cookie sessions, HMAC CSRF, Origin allowlist, Argon2id (copied) |
| 003 | **Read-only enforcement in depth:** explicit policy + session-policy intersection + botocore operation-allowlist hook + static guards + route inventory + offline default network |
| 004 | Owner and runtime DB roles, append-only audit, applied from M0/M1 (copied) |
| 005 | **Credential model:** AssumeRole only, ExternalId required, operator account allowlist, no stored AWS keys, temporary credentials in memory, preflight identity plus typed confirmation |
| 006 | **Fixture bundles in boto3 response shape** behind a shared `CloudApi` protocol, so fixture mode runs the real collector and normaliser, and bundles double as Stubber data |
| 007 | **In-house conservative policy evaluator**, rather than adopting PMapper, Cloudsplaining or Parliament, so every conclusion cites a statement; unmodelled features lower confidence and are listed |
| 008 | **Graph in Postgres tables**, bounded BFS in Python, React Flow view plus an accessible step list; no graph database |
| 009 | **Destructive-action protocol:** preview + HMAC confirm token bound to the impact + typed confirmation + same-transaction audit |

---

## 8. Risks

| Risk | Impact | Mitigation |
|---|---|---|
| IAM semantics are subtle (false positives or negatives) | Misleading findings | Conservative evaluator, confidence plus assumptions on every inference, a 40+ case evaluator table, golden scenarios, limitations in every report |
| AWS mode is only verified against stubs | Real-API quirks (pagination markers, regional S3 errors) are missed | Stubber data in boto3 response shape, with documented response shapes; optional manual check (Q2); limitations say "not validated against a live account" unless Q2 happens |
| Graph UI eats the schedule | Week 9 slips | The step list is primary and the graph is an enhancement; the dagre auto-layout is used with no custom layout work |
| Scope creep (more rules, services, multi-account) | Unfinished MVP | Hygiene rules are the first cut; anything else needs a PLAN update first |
| mypy strict with boto3 typing | Friction | `boto3-stubs`; all boto3 is isolated in `collector/aws/` |
| Secret-shape scanner false positives on policy strings | Rejected fixtures, noisy warnings | Context-aware patterns, tested against all scenarios plus a negative corpus |

---

## 9. Decisions and open questions for the user (before M0)

**Recommended defaults.** I'll proceed with these unless you say otherwise:
1. A standalone `cloudscope` repo, following the same milestone branch + PR workflow as APIShield. Foundations are copied from APIShield, with no shared package.
2. "Workspace" as the tenant unit (the SPEC's term), with the roles owner, analyst and viewer.
3. Fixture mode by default, with AWS mode disabled unless the operator enables it and uses the override compose file.
4. Botocore Stubber for adapter tests, with no moto and no live AWS in CI.
5. React Flow plus dagre for the graph.

**Questions that need your decision:**
* **Q1: Fixture upload.** Should analysts be able to **upload** fixture bundles, or should the app use the bundled scenarios only? *Recommended: allow uploads.* Uploads exercise the SPEC's "malicious fixture" threat for real, and the bundle validator is needed anyway. The cost is about half a day in M2. If you decline, the validator still runs on the bundled scenarios.
* **Q2: Sandbox AWS account.** Do you have a personal sandbox AWS account you would let CloudScope assume a read-only role in, for one manual verification run (never in CI)? If not, AWS mode ships as "stub-verified only", and the limitations will say so.
* **Q3: Hygiene rules.** Keep the hygiene rules CS-IAM-004 (stale keys) and CS-ACCT-001 (password policy) in scope? *Recommended: yes.* They make use of data the SPEC already requires collecting, and they are the first cut if the schedule slips.
* **Q4: Remediation format.** Remediation guidance will be prose plus example policy JSON, with **no copy-paste AWS CLI commands**, so the product never hands over executable write operations. Is that acceptable?
