# Case study: a PassRole escalation, found and verified fixed

> **Synthetic data.** Scenario `s1-passrole-escalation` and its fix `s6-remediated` use the AWS documentation account `111122223333`. No real account was analysed. Every screenshot below was captured by the Playwright journey that CI runs (`e2e/smoke.spec.ts`, "full journey").

## The account

A developer, `dev-alice`, needs to deploy Lambda functions. Her inline policy `lambda-deploy` allows three actions:

* `iam:PassRole` on `*`;
* `lambda:CreateFunction`;
* `lambda:InvokeFunction`.

Separately, an automation role, `ops-automation`, trusts `lambda.amazonaws.com` and has `AdministratorAccess`.

Neither grant looks alarming alone. Together they are a well-known privilege escalation.

## Attack

1. dev-alice creates a Lambda function and passes it `ops-automation` as its execution role. `iam:PassRole` on `*` allows that, and the role trusts Lambda.
2. She invokes the function. Its code runs with `ops-automation`'s credentials, which are administrator-equivalent.
3. She is now effectively an account administrator, without ever being granted admin.

## How CloudScope finds it

The run collects identities and policies through `iam:GetAccountAuthorizationDetails`. It is read-only, and the preflight showed the account and role first.

![Run detail](screenshots/run-detail.png)

**Rule CS-IAM-002** (risky PassRole) evaluates dev-alice's policies with the conservative evaluator (ADR-007):

* `iam:PassRole` on `ops-automation`'s ARN is allowed;
* both Lambda actions are allowed;
* the role trusts Lambda and is admin-equivalent (CS-IAM-001).

The finding is **critical, high confidence**.

![Findings](screenshots/findings.png)

The finding detail keeps what was **observed** apart from what is **inferred**:

* Observed:
  * the exact statements, each with policy, JSON pointer, source API call and collection time;
  * the role's trust statement.
* Inferred: "dev-alice can create a lambda resource running as ops-automation and so gain its administrator permissions". It lists its assumptions: SCPs and RCPs are not evaluated, and the compute service accepts the role.

![Finding detail](screenshots/finding-detail.png)

## Impact: the attack path

The attack-path graph (ADR-008) chains the two inferred steps from an entry point to the account administrator:

`dev-alice → CAN_PASS_ROLE_TO (lambda) → ops-automation → ADMIN_EQUIVALENT → account administrator`

The path is **medium** confidence even though both steps are high. dev-alice has no access key, and CloudScope never collects login profiles, so her console sign-in is an *assumed* entry point. The page says so.

![Attack path](screenshots/attack-path.png)

## Mitigation

The finding's remediation is prose plus example JSON (guidance only; CloudScope never changes an account):

* scope `iam:PassRole` to the specific roles dev-alice must pass, with an `iam:PassedToService` condition;
* never let non-admin principals pass an administrator role.

In `s6-remediated`, dev-alice's `lambda-deploy` policy keeps only `lambda:InvokeFunction`.

## Verification: the s6 comparison

The remediated account is analysed again and compared with the s1 run under **Reports**:

* CS-IAM-002 for dev-alice is **resolved**, with the reason "The current run assessed this and it passed". CloudScope only reports `resolved` when the new run actually re-assessed the same rule and subject. When coverage is missing it reports **not re-assessed**, which is what the s1 → s5 comparison shows for the bucket whose reads were denied.
* The attack path is **resolved**.
* The inventory diff shows the `lambda-deploy` policy document changed.
* `ops-automation is admin-equivalent` **persists**. That is correct: an administrator automation role still exists. It just can no longer be reached through PassRole.

![Comparison](screenshots/comparison.png)

The same evidence can be exported:

* `report.md` / `report.json`, with scope, UTC collection time, rule-pack version and hash, coverage, findings, paths, the comparison and the limitations;
* a `finding-exchange v1` document for ControlRoom, where the escalation is `resolved`.
