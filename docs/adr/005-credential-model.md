# ADR-005: Credential model — AssumeRole only, nothing stored

Status: Accepted (M0); implemented in M3 with the ExternalId amendment below. Date: 2026-11-29.

## Context

Analysing a real account means holding credentials for it. The SPEC lists credential leakage and arbitrary role assumption as threats. Storing customer access keys would turn CloudScope into a credential vault.

## Decision

* **No stored AWS credentials.** The UI and API never accept access keys. Fixture mode needs no credentials at all.
* **Source identity:**
  * Comes from operator-mounted credentials, used only with the AWS override compose file.
  * Its documented policy grants only `sts:AssumeRole` on the specific target role ARN.
* **Target role:**
  * A cloud account records the `role_arn` and up to 4 regions.
  * **Amended at M3:** the ExternalId is *derived*, `"cloudscope-" + HMAC-SHA256(CLOUDSCOPE_SECRET_KEY, "external-id:" + account UUID)[:48]`. The original plan (store only a hash, show the value once) cannot work, because `AssumeRole` needs the full ExternalId on every run. A derived value is recomputable and still never stored. Only the last 4 characters are kept for display, and the full value is shown once, at registration, with the trust-policy snippet.
  * Trade-off: rotating `CLOUDSCOPE_SECRET_KEY` changes every ExternalId, so the trust policies must then be updated (documented in `docs/aws/aws-mode.md`).
* **Account allowlist:**
  * Role ARNs must match `^arn:aws:iam::\d{12}:role/…$`.
  * The account must be in `CLOUDSCOPE_ALLOWED_AWS_ACCOUNT_IDS`. The operator sets that list in the environment, and it can't be widened from the UI.
  * Enabling AWS mode without an allowlist is a startup error (M0, `test_aws_mode_needs_an_allowlist`).
* **Temporary credentials** live in the worker's memory for one run. They are never persisted, logged or audited.
* **Identity before collection.** A preflight (`GetCallerIdentity` through the assumed role) shows the account ID, role ARN, regions and alias. A run requires a fresh preflight (under 10 minutes old) plus the user typing the account ID. If the identity differs from the registered account, the run is refused.
* **No instance-metadata fallback:** `AWS_EC2_METADATA_DISABLED=true` is set in every container and in CI.

## Consequences

* Operators manage the source identity outside CloudScope.
* AWS mode is verified against botocore Stubber data only, because there is no sandbox account (PLAN Q2). The limitations say so.
