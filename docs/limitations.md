# Limitations

Updated every milestone. At M3:

* **AWS mode is verified against botocore Stubber responses only, never against a live account** (no sandbox, PLAN Q2). The contract tests prove the exact calls, parameters, pagination and error mapping, and that AWS mode produces the same inventory as fixture mode for the same data. Real-API behaviour (regional S3 redirects, eventual consistency, partition differences) is not exercised.
* **Only the commercial `aws` partition is supported**, with a static region list. GovCloud and China are refused.
* **Rotating `CLOUDSCOPE_SECRET_KEY` changes every account's ExternalId** (it is derived, ADR-005), so trust policies must be updated afterwards.
* **S3 bucket calls go to the account's first region.** botocore's S3 region redirect handles buckets elsewhere; this has not been verified live.
* **A throttled call keeps nothing.** After 5 adaptive retries, any pages already received for that call are dropped and the call is a coverage gap.
* **AWS mode redacts secret-shaped values in collected metadata and counts them** (`secret_redactions` on the run). It does not reject the run, because cloud metadata is free text.

At M2:

* **Collection only.** M2 runs collect and normalise inventory. There are no findings or attack paths yet; those come in M4–M5.
* **Fixture mode only.** AWS mode is configured off and the adapter arrives in M3. The six scenarios use AWS documentation account IDs and are labelled Synthetic everywhere.
* **The collector reads CloudTrail once, from the account's first region.** In AWS mode (M3) that call will request shadow trails, so multi-region trails homed elsewhere appear. Per-region trail discovery is not modelled.
* **Access keys are compared by an HMAC keyed with `CLOUDSCOPE_SECRET_KEY`.** Rotating that key changes every key's natural key, so a later comparison (M6) across a rotation sees them as new.
* **Uploaded bundles are kept in the database as validated JSON.** They are re-validated on every use. Deleting an uploaded bundle is not offered yet.
* **The run worker is a single in-process thread** (ADR-001). Runs are processed one at a time, which is fine for a local tool.

At M1:

* **Workspaces and accounts are created with the operator CLI only.** There is no signup and no self-service password reset.
* **The login rate limiter is in memory, per API process.** It resets on restart, and it assumes a single uvicorn worker, which is how the compose stack runs.
* **Adding a member reveals whether an email has an account.** An owner who adds an unknown email gets "No active user with that email". Owners are trusted to that extent.
* **A removal preview expires after 5 minutes.** If anything about the member changes before confirming, the removal is refused and must be previewed again. This is by design.
* **The static read-only guard is name-based.** It flags write-style method names and `getattr` with a constant. It can't see a name computed at runtime. That is why read-only is layered: the runtime SDK hook (L3) and the read-only credentials (L1/L2) arrive in M3, before any AWS call exists.
* **AWS mode will be verified against botocore Stubber data only.** There is no sandbox account (PLAN Q2), so the real-API behaviour of the adapter is not validated against a live account.
* **The policy evaluator will not model SCPs, RCPs, permission boundaries in detail, session policies or service-specific quirks** (PLAN §1.6). Where these matter, findings will carry lower confidence and say so.
* **Local deployment only.** There is no TLS, and it's meant for a single host. It isn't designed or tested for internet exposure.
* **Synthetic data only.** Demo and CI never touch a cloud account. All account IDs are AWS documentation examples.
* **Not a certification.** CloudScope makes no claim of exhaustive detection or compliance.
