# ADR-001: In-process run worker, durable state in Postgres

Status: Accepted (M0, implemented in M2). Date: 2026-11-29. Carried over from APIShield.

## Context

Collection and analysis runs take seconds to minutes, which is too long for a request. Celery and Redis would add two moving parts and a broker to secure, for a single-host demo.

## Decision

* A daemon thread in the API process claims `analysis_runs` rows with `SELECT … FOR UPDATE SKIP LOCKED`, so state is durable in Postgres.
* On startup, orphaned `running` rows are marked `failed`, with reason `worker_restarted`.
* There is one active run per account, and starting runs is rate-limited per workspace.
* A run has a deadline of 10 minutes.

## Consequences

* There is no horizontal scaling of workers. That is acceptable for a local, single-host tool, and listed in the limitations.
* A crash loses the run in progress, but never leaves it looking successful.
