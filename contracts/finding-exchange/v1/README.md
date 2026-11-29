# Finding Exchange Format v1

This is a tool-neutral file format for handing findings from a security tool to ControlRoom.

ControlRoom owns this contract (ControlRoom `PLAN.md` §5). AgentGuard is the first tool to ship an exporter, so the schema was written here from the contract in §5.1. ControlRoom will adopt this directory unchanged. Both repositories keep an identical copy, and each runs its own validation test against it.

## Versioning

* `format_version` is `1.<minor>`. A minor version adds **optional** fields only. A consumer accepts any `1.x` file and ignores fields added after the minor version it knows.
* A new major version is a breaking change and gets a new directory, `v2/`.
* The schema is closed: unknown fields are rejected at every level of the v1 schema. This keeps typos and smuggled data out. Because of that, a minor version must update the schema copy everywhere it's used.

## Field semantics

| Field | Meaning |
|---|---|
| `source.tool`, `source.run_id` | Identify the run that produced the file. `run_id` is opaque. |
| `source.is_demo` | `true` when the data is synthetic (always the case in this portfolio) |
| `coverage` | What was *tested*, by outcome. Counts tests, not findings. |
| `findings[].key` | Stable fingerprint, unique per tool. A consumer matches findings on `(tool, key)`. |
| `findings[].status` | `open` means the test failed in this run. `resolved` means it was re-tested and now passes. `not_retested` means it wasn't run this time. Consumers resolve a finding only when its status is `resolved`. |
| `severity` | The tool's technical severity. It is **not** business risk: ControlRoom never rates a risk from it. |
| `observed` / `inference` / `impact` | What was seen, what it means, and why it matters, kept separate so evidence isn't mixed with interpretation |
| `remediation` / `verification` | What to change, and how to prove the change worked |
| `framework_hints` | Optional and indicative only (`NIST-CSF:PR.AA-05`). Consumers drop hints that aren't in their catalogue. |

## Security rules for producers and consumers

* No secrets, credentials, tokens or raw tool arguments in any field.
* All strings are untrusted display text. Consumers escape them on render, and never follow or fetch URLs found in them.
* Limits: at most 2,000 findings, string length caps, no NUL characters, no control characters or `<>` in titles. Consumers also enforce a 2 MB file limit and a JSON depth of at most 20.
