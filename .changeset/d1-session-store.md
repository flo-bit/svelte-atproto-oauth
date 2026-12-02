---
"@svelte-atproto/oauth": minor
---

Add a strongly consistent session store for Cloudflare on D1, with a distributed, fenced refresh lock, and APIs to act for a stored account.

- `cloudflareD1Sessions(binding)` (`/server/stores/cloudflare`) keeps each account's session and its refresh lock in one row of a D1 table, always read from the primary. Opt-in; `cloudflareKV` and custom stores keep working. It needs a D1 database used for nothing else and the table from `d1SessionSchema()`; `pruneD1Sessions(db)` deletes sessions idle for 400 days. Switching an app signs everyone out once; tokens are not migrated. A missing binding rejects with `CloudflareD1BindingError`, a missing table or column with `D1SessionSchemaError`.
- `atproto.api.restoreSession(did)` restores any stored account's session, for bots and invite links.
- `atproto.api.getGrantInfo(did)` reports when a grant was issued and last refreshed, and estimates how long it stays usable from assumed server limits (`grantLifetimes` to override).
- A restored session object now stays tied to the grant it was restored from. After a new login or a permission upgrade for that account, the old object's requests fail and it no longer reads, refreshes, overwrites or deletes the new grant. Restore per request.
- Logout now deletes the stored session under the session lock and revokes the token afterwards, instead of holding the lock during the revocation request. If the stored session cannot be deleted, `logout()` throws a 503 and keeps the cookies instead of reporting success; the `/client` `logout()` helper rejects instead of redirecting whenever the request failed or the response was not a success. Handle the rejection.
