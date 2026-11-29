# Shared Engineering Standard

## Architecture
Use a modular monolith per product. Avoid microservices/Kubernetes unless a demonstrated requirement justifies them. Backend layers: API routers/schemas, domain models/rules, services/use cases, repositories, security and audit. Frontend: app shell, feature modules, reusable components, typed API client.

## Baseline
Python 3.12+, FastAPI, Pydantic v2, SQLAlchemy 2, Alembic, PostgreSQL, React, TypeScript, Vite, Tailwind, Docker Compose, pytest, httpx, Playwright, Ruff, mypy/pyright, ESLint, Prettier, GitHub Actions. Use Redis/Celery only when asynchronous jobs are genuinely needed. Pin versions and use lockfiles.

## Security rules
- Deny by default; enforce authorization on every protected server-side operation.
- Validate resource ownership on read/update/delete/export; never trust client tenant IDs or role claims.
- Parameterized database access; validate all trust-boundary input.
- Use secure HttpOnly/SameSite cookies with CSRF protection where cookie sessions are chosen; do not store browser bearer tokens in localStorage.
- Rate-limit authentication and expensive operations.
- Redact tokens, credentials and sensitive payloads from logs.
- Treat imported documents, cloud metadata, prompts, tool descriptions and evidence as untrusted.
- Apply request timeouts, payload limits and safe outbound network controls.
- Use synthetic data only. Never commit secrets or employer-confidential information.
- CloudScope must be read-only. Destructive actions in any project require dry-run, explicit confirmation and audit.

## Testing
Unit tests for domain logic; integration tests against PostgreSQL for DB-specific behaviour; negative authorization tests for every sensitive resource; regression tests for each fixed vulnerability; browser smoke tests for critical journeys. Test failure paths, malformed input, rate limits and tenant boundaries.

## CI
Formatting/lint, type checks, unit/integration tests, Gitleaks, Semgrep or CodeQL, OSV/dependency scan, Trivy container scan and build. Use least-privilege workflow permissions; pin third-party actions where practical; do not expose secrets to untrusted pull-request code.

## Done means
Clean clone works; core workflow is end-to-end; security tests pass; CI green; no secrets committed; threat model and limitations documented; `.env.example`, migrations and seed data included; screenshots/demo and case study explain attack, impact, mitigation and verification.
