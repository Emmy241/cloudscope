# ADR-002: Server-side cookie sessions with HMAC CSRF

Status: Accepted (M0, implemented in M1). Date: 2026-11-29. Carried over from APIShield and AgentGuard.

## Context

The UI needs authentication. Browser-held bearer tokens in storage are exposed to XSS, and the shared engineering standard forbids them.

## Decision

* **Sessions:** server-side, behind an HttpOnly cookie with `SameSite=Strict`, `Path=/api` and `Secure` (required in production). The session token is stored hashed, rotated on login, and has idle and absolute expiry.
* **CSRF:** an HMAC token bound to the session, required on every state-changing request, plus an Origin allowlist.
* **Passwords:** Argon2id.
* **Login defences:** a rate limit per account and per IP, and identical 401s for unknown users and wrong passwords.
* **Accounts:** created by the operator CLI only. There is no self-signup.

## Consequences

The controls are proven in APIShield and AgentGuard, and are copied rather than shared, so that each portfolio repo stands alone. Their tests are copied with them in M1.
