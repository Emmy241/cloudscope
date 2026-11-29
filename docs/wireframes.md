# Wireframes (low fidelity)

These follow the shared [UI/UX guide](ui-ux-guide.md): dark navigation, light surfaces and an amber accent. In addition:
* Severity, provenance and status are always shown as text (plus an icon), never by colour alone.
* Timestamps carry a timezone.
* Observed facts and inferences are visually and textually separate.
* Coverage gaps are shown, never hidden as passes.

## Shell

```
┌────────────────┬──────────────────────────────────────────────────────────────────┐
│ CloudScope     │ [Menu] CloudScope / Findings  [Workspace ▾] [Read-only · Synthetic data] │
│                ├──────────────────────────────────────────────────────────────────┤
│ Overview       │  Page title                                       [Primary action]│
│ Accounts       │  Subtitle                                                         │
│ Inventory      │                                                                   │
│ Findings       │  content…                                                         │
│ Attack Paths   │                                                                   │
│ Analysis Runs  │                                                                   │
│ Reports        │                                                                   │
│ Settings       │                                                                   │
└────────────────┴──────────────────────────────────────────────────────────────────┘
```

## Overview (M6; M0 shows system status only)

```
 Latest run: Synthetic s1 · 111122223333 · 2026-11-29 10:00 UTC · Completed (partial ⚠ 2 calls denied)
 ┌ Findings ─────┐ ┌ Critical/high ┐ ┌ Attack paths ┐ ┌ Not assessed ┐   each tile links to its records
 │ 7             │ │ 3             │ │ 2            │ │ 1            │
 └───────────────┘ └───────────────┘ └──────────────┘ └──────────────┘
 ⓘ No findings does not mean secure: see coverage and limitations.
```

## Accounts (M2–M3)

```
 Accounts                                                     [Register account]
 Alias / ID              Mode       Role ARN                         Regions        Health
 demo-s1 / 111122223333  Synthetic  (fixture)                        eu-west-1      ✓ Preflight 2 min ago
 prod-read / 444455556666 AWS       arn:aws:iam::4444…:role/CloudScopeReadOnly  eu-west-1,us-east-1  ⚠ Preflight expired

 Start analysis ─────────────────────────────────────────────────
 Identity (from preflight, not from the form):
   Account 111122223333 · Role arn:aws:iam::111122223333:role/… · Regions eu-west-1
 Type the account ID to confirm: [____________]   [Start read-only analysis]
```

## Inventory (M2)

```
 Filters: [Kind ▾] [Search name/ARN]           Run #4 · collected 2026-11-29 10:00 UTC
 Kind    Name            ARN                                      Policies   Last used
 User    dev-alice       arn:aws:iam::111122223333:user/dev-alice  2 attached, 1 inline   …
 Role    ops-automation  …                                        AdministratorAccess
 Detail drawer: attached / inline / group policies · trust document (code view, read-only)
```

## Findings (M4)

```
 Filters: [Rule ▾] [Severity ▾] [Confidence ▾] [Principal]
 ▲ High  CS-IAM-002 v1.0  Risky PassRole: dev-alice → ops-automation   Confidence: High

 Finding detail
 What happened · Why it matters
 Observed evidence   (source: iam:GetAccountAuthorizationDetails · 2026-11-29 10:00 UTC)
   policy arn:… statement #2 → "iam:PassRole" on "*"
 Inference (assumptions: no SCP or permission boundary evaluated)
   dev-alice can gain the permissions of ops-automation
 Affected principal / resource · Remediation (prose + example policy JSON) · Verification
```

## Attack Paths (M5)

```
 Path list: Entry → Target · Length · Confidence
 Step list (primary, accessible):
  1. dev-alice ── CAN_PASS_ROLE_TO (inferred, CS-IAM-002) ──▶ ops-automation
  2. ops-automation ── ADMIN_EQUIVALENT (inferred, CS-IAM-001) ──▶ account admin
 Graph view: solid = observed, dashed = inferred, each edge labelled in text
 Legend: ━━ Observed (from collected documents)   ┅┅ Inferred (rule + assumptions)
```

## Analysis Runs (M2)

```
 Run #4 · Partial ⚠ · Synthetic · rule pack 1.0.0 (sha256 …) · 2026-11-29 10:00–10:01 UTC
 Scope: account 111122223333 · role … · regions eu-west-1
 Coverage: 17 calls ok · 1 denied (s3:GetBucketPolicy customer-exports) · 1 throttled
 Collection errors (codes only, never messages)
```

## Reports (M6)

```
 [Download report.json] [Download report.md]   Compare: [Run #3 ▾] → Run #4
 New 2 · Persisting 4 · Resolved 1 · Not re-assessed 1 (coverage missing)
```

## Settings (M1, M4)

```
 Workspace · Members (role: viewer / analyst / owner; remove needs a preview and typed confirmation)
 Rules: ID · version · rationale · evidence fields
 Audit timeline
```
