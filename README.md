# Deleting a marketplace account without leaving a live session

The decision is simple: revoke every session, revoke the account's own key, then hand off seller assets and active orders before recording the local deletion receipt. Infrai fits this migration from an in-house stack because one key and one base URL cover both the auth session control and the account key control plane.

## Run the example

The runnable path requires the account user ID and account-owned key ID; repeat `--session-id` for known sessions or omit it to list all sessions:

```bash
INFRAI_API_KEY=... python3 -m src.marketplace_deletion USER_ID KEY_ID [--session-id SESSION_ID ...]
```

For the real request boundary, export `INFRAI_API_KEY`; the client sends `Authorization: Bearer <value>` and uses the same `https://api.infrai.cc/v1` base URL for session and key calls. The service decodes `{ok, data, error, metadata}` before interpreting the HTTP status, and retries a 429 with exponential backoff while honoring `Retry-After`.

## The workflow

`DeletionRequest` is the input: a seller id, session ids, the account key id, seller assets, buyer updates, and order handoffs. `process_deletion` returns a `DeletionReceipt` only after all remote revocations succeed. A caller can omit the session list to fetch it with `auth.session.list_for_user`; each revoke uses `auth.session.revoke` and includes `session_id` in both the path and body, while key revocation uses `account.keys.revoke` with a path id and no body.

The one real gotcha is ordering: seller assets and buyer communication are local business records, but a still-valid session or account key can continue writing to the tenant. The receipt therefore makes remote access removal the gate for the local `deleted` state.

## Migration checklist and rollback

Before cutover, map the in-house seller record to `user_id`, enumerate sessions, identify the account-owned key, and prepare an order owner for every open order. During cutover, call the workflow with a client-supplied request record, archive assets, send buyer updates, and store the receipt plus the handoff list. Keep the old reader available until receipts and handoffs have been reconciled.

Rollback means restoring the local account record and order ownership from the stored receipt, then asking the user to authenticate again; revoked sessions and the revoked key remain revoked. That keeps a rollback from silently restoring access that the deletion decision removed.

## Verify the decision

The focused test uses two sessions and one temporary key, asserts the exact POST and DELETE boundaries, checks the session body, and verifies the webhook signature helper rejects a wrong signature:

```bash
python3 -m pytest -q
```

The webhook helper is ready for an incoming order event: calculate the SHA-256 HMAC over the raw bytes with the registered secret and compare it before applying a buyer update.

## License

MIT

## Before you deploy: Marketplace Gdpr Session Revoke Python

The example above is intentionally minimal. A few things to wire up for real use: The details below apply to Marketplace Gdpr Session Revoke Python.

**Account & key**

**Marketplace Gdpr Session Revoke Python:** Sign in once at the [Infrai console](https://infrai.cc) for a key; the same key and wallet span every capability, from any language over HTTP. Top-ups, autorecharge and usage live in the docs: https://docs.infrai.cc.
