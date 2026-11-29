# CloudScope — Cloud Identity & Attack Path Analyzer

## Product objective
A read-only AWS analyser that inventories IAM identities, policies and selected resource exposure, then produces explainable findings and identity-to-resource paths.

## Target users
Security engineers, application/cloud engineers and technology/cyber risk practitioners.

## Technology baseline
FastAPI, Python/boto3, PostgreSQL, React, TypeScript, Docker Compose, pytest, graph visualisation library, GitHub Actions.

## Functional scope
- Local synthetic fixture mode that works without AWS credentials.
- Optional AWS AssumeRole collection using a documented read-only policy.
- Inventory IAM users, groups, roles, attached/inline policies and trust policies.
- Collect access-key metadata only, account password policy, selected S3 public-access/encryption configuration and CloudTrail status.
- Versioned rules for wildcard admin actions, risky PassRole combinations, broad trust, public S3 configuration and insufficient CloudTrail.
- Typed attack-path graph with evidence/inference distinction.
- Snapshot comparison, findings export and remediation guidance.

## Architecture
React UI -> FastAPI -> collection service (local fixture or boto3 read-only adapter) -> normalized inventory -> versioned rule engine -> findings/path graph -> PostgreSQL snapshots and reports. Show account ID, role ARN, region and collection time. No write APIs or automatic remediation.

## Threat model
Assets: cloud inventory, findings, account identifiers and AssumeRole configuration. Threats: credential leakage, excessive permissions, accidental write action, malicious fixture, incorrect inference, cross-workspace access and arbitrary role assumption. Controls: read-only IAM policy, AssumeRole, strict scope, no secret collection, evidence-backed rules, inference labels and workspace authorization.

## UI/UX specification
Navigation: Overview, Accounts, Inventory, Findings, Attack Paths, Analysis Runs, Reports, Settings. Account screen shows alias/ID, role, region and connection health. Findings show rule ID, severity, confidence, principal/resource and evidence. Graph uses typed edges and a legend distinguishing observed from inferred relationships. Analysis run shows scope, time, rule version, coverage and collection errors.

## Acceptance criteria
- [ ] Local fixture mode works without cloud credentials.
- [ ] AWS collection uses and documents read-only permissions.
- [ ] Account and role identity are displayed before collection.
- [ ] No write/remediation operation exists in MVP API.
- [ ] Collection is paginated, bounded and handles throttling/denied calls.
- [ ] Secret access key values and secret material are never collected or stored.
- [ ] Every rule has stable ID, version, rationale, evidence fields and tests.
- [ ] Observed facts are distinct from inferred relationships.
- [ ] At least three synthetic attack-path scenarios are correctly explained.
- [ ] S3 public access and CloudTrail configuration fixtures are detected.
- [ ] Re-analysis supports snapshot comparison.
- [ ] Workspace authorization is tested.
- [ ] Reports include scope, timestamp, rule version and limitations.
- [ ] Local Docker Compose demo runs from a clean clone.

## Non-functional requirements
- Docker Compose local deployment, environment-based configuration and database migrations.
- Server-side authorization, deny-by-default, input validation and safe error handling.
- Structured logs and audit events that do not contain secrets or sensitive payloads.
- Unit, integration, negative authorization and security regression tests.
- CI: lint, type-check, tests, secret scanning, SAST, dependency scanning and container scanning.
- Health/readiness checks, `.env.example`, seeded synthetic data and reproducible demo instructions.
- Document assumptions, coverage, limitations and security decisions.

## Explicit exclusions
Do not turn the MVP into a broad commercial platform. Do not claim certification, exhaustive vulnerability detection, customer adoption or production deployment. Do not connect to real third-party targets or cloud accounts without explicit configuration and authorisation.
