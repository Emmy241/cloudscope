# ADR-009: Destructive-action protocol — preview, bound token, typed confirmation, audit

Status: Accepted (M1, first applied to member removal; account and run deletion follow in M2). Date: 2026-11-29.

## Context

The shared engineering standard requires a dry run, explicit confirmation and an audit row for every destructive action. A confirmation dialog alone has two weaknesses:
* It confirms what the client *believes*, which may be stale. For example, the member may have been promoted to owner since the page loaded.
* A replayed or forged request skips it entirely.

## Decision

1. **Preview (dry run).** `POST …/{resource}/delete-preview` computes the exact impact (for member removal: the member, their current role and the memberships removed) and changes nothing except an audit row, `*.delete_previewed`. It returns the impact, the value to type, and a confirm token:
   `expires.HMAC(secret_key, "destructive:" user | action | resource | sha256(impact) | expires)`, valid for 5 minutes.
2. **Confirm.** `DELETE …/{resource}` with `{confirm_token, confirm}`.
   * The server **recomputes** the impact and verifies the token against it, so the token is bound to the previewing user, the action, the resource, the impact they saw and the expiry.
   * Any mismatch returns the same `409`, "preview again": another user's token, another resource, expired, or an impact that changed in between.
   * A wrong typed value returns `422`.
3. **Audit.** The deletion and its audit row (`member.remove`, with the counts) commit in one transaction. Refusals remove nothing and write no removal row.
4. **Who:** only owners (`members.manage`, and `data.delete` for M2's deletions). A last owner can't even be previewed for removal.

**Design notes:**
* Tokens are stateless, so nothing is stored server-side.
* The `destructive:` domain prefix means a CSRF MAC made with the same key never validates as a confirm token.

## Consequences

* The UI shows the server's impact (not the client's assumption) and keeps the confirm button disabled until the typed value matches.
* A preview that went stale needs a second preview. That is intentional.
* Tests: `test_confirm_tokens.py` covers binding, expiry, malformed and forged tokens, and the CSRF domain separation. `test_member_removal.py` covers no token, another owner's token, another member's token, an expired token, a changed impact, a wrong typed value, no removal row on refusal, the last owner, and non-owners. Playwright runs the full flow.
