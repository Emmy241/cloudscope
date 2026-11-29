# ADR-007: A small, conservative IAM policy evaluator

**Status:** Accepted (M4, 2026-11-29)

## Context

Rules such as admin-equivalence (CS-IAM-001) and PassRole escalation (CS-IAM-002) must answer "do these identity policies allow action A on resource R?". Full IAM evaluation also involves SCPs, RCPs, permission boundaries, session policies, resource policies, `NotPrincipal`, condition operators with request context, and service-specific quirks. CloudScope cannot see most of that context in a snapshot.

We could:

1. use a third-party simulator (for example the IAM policy simulator API), which is an extra AWS call per question and not available offline in fixture mode;
2. write a full evaluator, which is a large surface that would still lack request context, so it would appear more precise than it is;
3. write a small evaluator for the parts a snapshot can answer, and lower confidence where it cannot.

## Decision

Option 3: `app/domain/policy/evaluator.py`.

* **Supported:**
  * Allow and Deny;
  * `Action`/`NotAction` and `Resource`/`NotResource`, with `*` and `?` wildcards (actions case-insensitive, resources case-sensitive);
  * explicit Deny wins.
* **Conditions are not evaluated.**
  * A matching Allow with a Condition gives `conditional`.
  * A matching Deny with a Condition may not apply, so it does not cancel an Allow. It also makes the answer `conditional`.
  * Condition keys are returned so findings can list them as assumptions.
* **Every answer cites the statements behind it** (policy source + `/Statement/<i>`), and findings turn those citations into evidence references.
* **Confidence:**
  * `high`: an unconditional allow with no boundary present;
  * `medium`: conditions present;
  * `low`: a permissions boundary is attached (not modelled).
* **Every finding's inference lists what is not modelled:** SCPs and RCPs are always listed, and a boundary is listed when one is present.

## Consequences

* Answers are deterministic and offline. The evaluator is covered by a 41-case table (`tests/unit/test_policy_evaluator.py`).
* The evaluator can report something as allowed when an SCP or a condition would deny it in practice. Such findings are labelled as inferences, with their assumptions and confidence, and never presented as fact (threat T7).
* An admin policy written as `NotAction` is evaluated correctly, but CS-IAM-001 only detects the `Action: "*"` / `iam:*` / `sts:*` forms. This is listed in `limitations.md`.
