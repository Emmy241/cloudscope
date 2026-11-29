# ADR-008: Attack-path graph in Postgres with a bounded search

**Status:** Accepted (M5, 2026-11-29)

## Context

Findings describe single weaknesses. An attack path chains them: who can start, which steps follow, and what they reach. The chain must stay honest about what was **seen** and what was **concluded**, and it must stay bounded on large accounts. A graph database would add a service, a network path and a new query language for a few hundred to a few thousand edges per run.

## Decision

* **Storage.** The graph is built in Python per run (`app/domain/graph/build.py`) and stored in three Postgres tables: `graph_nodes`, `graph_edges` and `attack_paths`. There is no graph database.
* **Two kinds of edge, kept apart.**
  * **Observed edges** come straight from collected documents. Each cites its item, JSON pointer, source operation and collection time:
    * `MEMBER_OF`;
    * `HAS_POLICY`;
    * `TRUSTS`;
    * `BUCKET_GRANTS`.
  * **Inferred edges** carry the rule or check that produced them (`rule_id`), their assumptions and a confidence:
    * `ADMIN_EQUIVALENT` (CS-IAM-001);
    * `CAN_PASS_ROLE_TO` (CS-IAM-002);
    * `CAN_ASSUME` (CS-IAM-003 for unmitigated external trust, or `evaluator` within the account);
    * `CAN_READ` / `CAN_WRITE` (`evaluator`);
    * `PUBLIC_ACCESS` (CS-S3-001).
  * A database check refuses an inferred edge without a `rule_id`.
* **What the search walks.** Only reachability edges are walked: `MEMBER_OF` and the inferred kinds. `HAS_POLICY`, `TRUSTS` and `BUCKET_GRANTS` describe structure and are not walked.
* **Entry points:**
  * users with an active access key (observed);
  * other users, as an **assumed** console sign-in, because PLAN §1.9 forbids collecting login profiles. Their paths are capped at medium confidence and say why.
  * external accounts and `*`.
* **Targets:** `account_admin`, sensitive buckets, and buckets that CS-S3-001 found public.
* **Search.** A BFS from sorted entry points, so results are deterministic, keeping the shortest path per (entry, target).
  * Bounds: depth 6, 50 paths, 20,000 edges visited. When a bound stops the search, the run records it and the UI shows it.
  * A node that is admin-equivalent only continues to `account_admin`.
  * A group's admin grant is only walked for members who are admin overall, so a member's own Deny is respected.
* **Explanation.** Each step is one templated sentence, and a path's confidence is the lowest of its steps. No language model is involved.
* **UI.** The step list is the primary, accessible view. The React Flow + dagre graph view is optional and lazy-loaded. Observed edges are solid and inferred edges dashed, and every edge is also labelled with its kind and provenance in text.

## Consequences

* The `s1`–`s4` golden paths are exact (node sequence, edge kinds, provenance, rule, step text), and `s6` produces none of them.
* A generated account with 2,000 principals stays within the bounds in well under 10 s.
* Mitigated external trust (`sts:ExternalId`, `aws:PrincipalOrgID`) produces no `CAN_ASSUME` edge. The path view shows unintended reachability, not intended vendor access. The `TRUSTS` edge is still stored as observed.
* Not modelled (see `limitations.md`):
  * SCPs and permission boundaries in path pruning;
  * resource policies granting named principals;
  * service-linked chains other than the four CS-IAM-002 compute paths.
