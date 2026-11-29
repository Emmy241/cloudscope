# Acceptance criteria and evidence

Every SPEC acceptance criterion, with the tests that prove it. Paths are relative to the repository root. All tests run in CI (`.github/workflows/ci.yml`):

* **`api` job:** unit, golden, security and integration tests against Postgres.
* **`web` job:** Vitest, with axe on the Findings, Attack Paths and Reports pages.
* **`containers` job:** the real stack from a clean clone, Playwright, Schemathesis and Trivy.
* **`sast`, `secrets` and `dependencies` jobs:** Semgrep, Gitleaks and OSV.

AWS mode has been verified against botocore Stubber responses only, never a live account (PLAN Q2).

| # | Criterion | Evidence |
|---|---|---|
| 1 | Local fixture mode works without cloud credentials | `api/tests/integration/test_accounts_runs.py::test_fixture_runs_need_no_aws_credentials_or_network` (AWS environment unset, sockets blocked). The CI `containers` job proves the API container has no internet egress (connection probes plus a positive control). The Playwright journeys run fixture mode only. |
| 2 | AWS collection uses and documents read-only permissions | `docs/aws/cloudscope-readonly-policy.json` and `docs/aws/aws-mode.md`. `api/tests/security/test_readonly_policy.py::test_the_documented_policy_is_exactly_the_generated_one` and `::test_every_action_is_explicit_and_read_only` (credential-bearing reads are denied). `api/tests/security/test_readonly_guard.py` covers the runtime SDK hook. `api/tests/security/test_static_readonly.py` and `.semgrep/readonly.yml` are proven against planted violations. |
| 3 | Account and role identity are displayed before collection | `api/tests/integration/test_accounts_runs.py::test_run_requires_a_fresh_preflight_and_the_typed_account_id`, `::test_identity_comes_from_the_bundle_not_the_client`. `api/tests/integration/test_aws_mode.py::test_preflight_assumes_the_role_and_shows_the_real_identity`, `::test_a_preflight_identity_mismatch_refuses_the_run`. Playwright: "register a synthetic account, preflight, run" checks the role ARN shown before "Start analysis" is enabled. |
| 4 | No write/remediation operation exists in the MVP API | `api/tests/security/test_route_inventory.py::test_every_route_is_classified`, `::test_no_route_is_named_like_a_remediation`, `::test_writes_only_touch_cloudscope_records`. Semgrep `readonly.yml` and `test_static_readonly.py` ban write-style SDK calls. |
| 5 | Collection is paginated, bounded and handles throttling/denied calls | `api/tests/unit/test_collector.py` (page cap, never requesting beyond it, denied, throttled, absent codes). `api/tests/security/test_aws_adapter.py::test_pagination_follows_three_pages`, `::test_page_cap_truncates_and_stops_requesting`, `::test_access_denied_and_throttling_map_to_coverage_gaps`. Golden `test_s5_is_partial_with_the_denied_and_throttled_calls_listed`. |
| 6 | Secret access key values and secret material are never collected or stored | No secret-bearing operation is allowlisted (`test_readonly_policy.py`). `api/tests/golden/test_scenarios.py::test_full_access_key_ids_are_never_in_inventory`. `api/tests/integration/test_accounts_runs.py::test_secret_canary_never_reaches_the_database_or_logs`. `api/tests/integration/test_aws_mode.py::test_an_aws_run_collects_and_never_stores_the_temporary_credentials`. `api/tests/integration/test_report_contents.py::test_canary_secrets_in_stored_rows_never_reach_either_format`. The CI `containers` job greps the logs for secrets. |
| 7 | Every rule has stable ID, version, rationale, evidence fields and tests | `api/tests/unit/test_rules.py::test_every_rule_has_metadata_and_tests` (registry introspection, which also requires finding, pass and `not_assessed` tests per rule). `api/tests/unit/test_policy_evaluator.py` (41-case table). The rule pack version and hash are stored on every run and shown under Settings → Rules. |
| 8 | Observed facts are distinct from inferred relationships | `api/tests/unit/test_attack_paths.py::test_observed_edges_have_source_operation`, `::test_inferred_edges_have_rule_and_assumptions`. `api/tests/integration/test_findings.py::test_finding_detail_separates_facts_and_inferences`. `api/tests/integration/test_attack_paths_api.py::test_path_detail_keeps_observed_and_inferred_apart`, `::test_database_refuses_an_inferred_edge_without_a_rule`. Vitest: the legend and step list label provenance in text. |
| 9 | At least three synthetic attack-path scenarios are correctly explained | Golden paths for s1, s2, s3 and s4 (`api/fixtures/scenarios/*/expected.json`, exact node sequence, edge kinds, provenance, rule and step text). `api/tests/golden/test_scenarios.py::test_each_scenario_produces_its_attack_path`, `::test_s6_produces_none_of_the_s1_to_s4_paths`. `api/tests/integration/test_attack_paths_api.py::test_stored_paths_match_the_golden_file`. Case study: `docs/case-study.md`. |
| 10 | S3 public access and CloudTrail configuration fixtures are detected | Golden findings for s4 (`expected.json`). `api/tests/integration/test_findings.py::test_s4_detects_public_bucket_and_cloudtrail`, `::test_s5_denied_bucket_is_not_assessed_not_passed`. `api/tests/unit/test_rules.py` (CS-S3-001, CS-S3-002, CS-LOG-001 cases). Playwright: "s1 findings explain the PassRole escalation; s4 detects the bucket and trail". |
| 11 | Re-analysis supports snapshot comparison | `api/tests/unit/test_compare.py::test_s1_to_s6_resolves_the_passrole_escalation_and_its_path`, `::test_s1_to_s5_marks_the_denied_bucket_not_reassessed_never_resolved`. `api/tests/integration/test_report_contents.py::test_compare_s1_to_s6_and_s1_to_s5_through_the_api`. Playwright "full journey" (compare under Reports). |
| 12 | Workspace authorization is tested | `api/tests/integration/test_authz_matrix.py::test_authorization_matrix` (every route × 6 caller types), `::test_non_member_cannot_distinguish_existing_from_missing`, `::test_denied_requests_do_not_mutate`, `::test_every_workspace_route_is_in_matrix` (the coverage guard). |
| 13 | Reports include scope, timestamp, rule version and limitations | `api/tests/integration/test_report_contents.py::test_json_report_states_scope_timestamp_rule_pack_and_limitations`, `::test_markdown_report_has_every_section`, `::test_report_numbers_equal_database_counts`, `::test_markdown_injection_from_stored_strings_is_neutralised`. `api/tests/integration/test_finding_export.py` (finding-exchange v1 against the vendored contract schema). |
| 14 | Local Docker Compose demo runs from a clean clone | `scripts/demo.sh`, verified from a fresh clone (M7). The CI `containers` job builds and runs the stack from the checked-out tree with a generated `.env`, then runs Playwright and Schemathesis through nginx. |

## Threat review (M7)

Every threat in [threat-model.md](threat-model.md) (T1–T16) has an implemented control with a named test. Residual risk is listed in [limitations.md](limitations.md), in particular:

* AWS mode is verified against stubs only;
* SCPs, RCPs and permission boundaries are not evaluated;
* console sign-in is assumed, because login profiles are never collected;
* the deployment is local only, with no TLS.
