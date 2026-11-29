# AWS mode

CloudScope analyses a real AWS account **read-only**. It is off by default; the demo and CI run in fixture mode only.

> **Verification status:** AWS mode is verified against botocore `Stubber` responses built from the synthetic scenarios, not against a live account (PLAN Q2). The contract tests prove the exact calls and parameters; real-API quirks (regional S3 redirects, eventual consistency) are not exercised.

## What CloudScope can and cannot do

| Layer | Control | Proven by |
|---|---|---|
| L1 | The target role's policy is [cloudscope-readonly-policy.json](cloudscope-readonly-policy.json): 17 explicit `Get*`/`List*`/`Describe*` actions, no wildcards, no object reads, no credential report | `test_readonly_policy.py` (generated from the allowlist; equal both ways; checked against botocore's service models) |
| L2 | `AssumeRole` always passes the same document as the session `Policy`, with your ExternalId and `DurationSeconds=900`. Effective permissions are the intersection, so even an over-privileged role yields read-only credentials | `test_assume_role_passes_the_session_policy_external_id_and_900_seconds` |
| L3 | A botocore hook refuses any operation outside the allowlist before signing; clients only for IAM, S3, S3 Control, CloudTrail and STS, in listed regions; no endpoint override; the assumed session cannot assume further roles | `test_readonly_guard.py` (16 write-style calls refused with zero network attempts; mutation test) |
| L6 | Only this override gives the API internet egress | CI egress probes on the default stack |

Temporary credentials live in the worker's memory for one run. They are never written to the database, logs or audit trail (`test_an_aws_run_collects_and_never_stores_the_temporary_credentials`).

## Set up

1. **Source identity** (where CloudScope runs). Give it only [source-identity-policy.json](source-identity-policy.json): `sts:AssumeRole` on the one target role ARN. Configure it as an AWS CLI profile on the host.
2. **Allowlist and switch.** Create `.env.aws` (git-ignored) next to `.env`:

   ```
   CLOUDSCOPE_AWS_MODE_ENABLED=true
   CLOUDSCOPE_ALLOWED_AWS_ACCOUNT_IDS=111122223333
   CLOUDSCOPE_AWS_SOURCE_ACCOUNT_ID=999988887777
   AWS_PROFILE=cloudscope-source
   ```

   Startup fails if AWS mode is on without an allowlist. The allowlist cannot be changed from the UI.
3. **Start with the override:** `docker compose -f docker-compose.yml -f docker-compose.aws.yml up -d`.
4. **Register the account** (Accounts → AWS account): role ARN and up to four regions. CloudScope shows the **ExternalId once**, with a trust-policy snippet like [trust-policy.example.json](trust-policy.example.json).
5. **In the target account**, create the role with that trust policy and attach [cloudscope-readonly-policy.json](cloudscope-readonly-policy.json).
6. **Preflight** shows the assumed-role ARN, account ID, alias and regions. A run starts only after you type the account ID, within 10 minutes of a successful preflight, and only if the resolved account matches the registered one.

## The ExternalId

It is derived from `CLOUDSCOPE_SECRET_KEY` and the account's internal ID (an HMAC), so nothing is stored and it can be recomputed for every AssumeRole (ADR-005). Consequence: **rotating `CLOUDSCOPE_SECRET_KEY` changes every ExternalId**; re-register the accounts and update their trust policies afterwards.

## Errors

A failed preflight records only the AWS error code (`AccessDenied`, `NetworkError`, …), never the message, which can echo ARNs and parameters. Denied, throttled (after 5 adaptive retries) and truncated calls during a run are coverage gaps, shown per call on the run page.
