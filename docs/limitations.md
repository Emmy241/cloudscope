# Limitations

Updated every milestone. At M7 (release):

* **AWS mode is verified against botocore Stubber responses only**, never against a live account. Everything else in this list applies to both modes.
* **The database image runs `apk upgrade` at build time**, so two builds on different days can contain different (newer) Alpine packages. The base image is digest-pinned and Trivy gates every build in CI.
* **The `finding-exchange v1` export marks base findings `resolved` or `not_retested` only when a comparison base is chosen.** Without one, every finding is `open`.
* **Local deployment only:** plain HTTP on 127.0.0.1, one host, no TLS. It is not designed or tested for internet exposure.

At M6:

* **Comparison works across CloudScope account registrations of the same AWS account ID.** In the demo, s1 to s6 are separate fixture registrations of account 111122223333, so the comparison warns "different data sources". Runs of different AWS accounts are refused.
* **`resolved` means "assessed again and not found".** A finding whose subject no longer exists is also `resolved`, with that reason. When the current run could not answer, the item is `not_reassessed`.
* **Inventory changes cover principals and policy documents only.** Bucket and trail setting changes show up through the findings they affect.
* **Reports are generated on request from stored rows and are not stored.** Each export writes a `report.exported` audit row (format, comparison, redaction count).
* **Markdown reports escape all punctuation in stored text**, so ARNs read as `arn:aws:iam::…` with backslashes in the raw file. Rendered Markdown shows them normally.

At M5:

* **Console sign-in is assumed, not observed.** Login profiles are never collected (PLAN §1.9), so a user without an active access key is an *assumed* entry point. Such paths are capped at medium confidence and say so.
* **Paths do not apply SCPs, RCPs or permission boundaries as pruning.** Edges inherit the evaluator's assumptions (ADR-007) and lower confidence instead.
* **Mitigated external trust is not a path.** A role trusted by an external account with `sts:ExternalId` or an organisation condition has an observed `TRUSTS` edge but no `CAN_ASSUME` edge. The view shows unintended reachability.
* **`CAN_READ`/`CAN_WRITE` come from identity policies only**, and only towards target buckets (sensitive or public). Bucket policies granting named principals are stored as observed `BUCKET_GRANTS` edges but are not walked.
* **Only the shortest path per entry and target is kept**, within depth 6, 50 paths and 20,000 edges visited. When a bound stops the search, the run and the UI say so.
* **The base fixture's read-only policy grants `s3:Get*` on `*`**, so ops-bob (and dev-alice, through the developers group) can read the sensitive bucket in every scenario. That is a true path and appears in each golden file, including s6.

At M4:

* **The policy evaluator does not evaluate conditions, SCPs, RCPs, permission boundaries or session policies** (ADR-007). A conditional allow lowers confidence to medium, and a boundary lowers it to low. Every inference lists these assumptions, so a finding can overstate access that an SCP would block.
* **CS-IAM-001 detects `Action` wildcards (`*`, `iam:*`, `sts:*`) on `Resource: "*"` only.** An administrator policy written with `NotAction` is not reported as admin-equivalent.
* **CS-IAM-002 checks four compute paths** (Lambda, EC2, CloudFormation, Glue) and only for passable roles that are admin-equivalent. It does not model passing a less privileged role that still matters.
* **CS-S3-001 does not read object ACLs, object ownership or access points.** Bucket policy conditions are not evaluated; a conditional public grant gets medium confidence.
* **CS-LOG-001 sees only this account's trails.** An organisation trail managed from another account looks like a missing trail. The inference says so.
* **Hygiene rules measure age against the collection time.** For fixtures, that is the bundle's own `collected_at`, so golden results do not drift with the calendar.
* **One finding per fingerprint per run.** If two subjects ever produced the same fingerprint, the second is stored only as a rule result.

At M3:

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
