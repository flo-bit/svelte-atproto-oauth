---
"@svelte-atproto/oauth": minor
---

Add a strongly consistent session store for Cloudflare with a distributed, fenced refresh lock, and APIs to act for a stored account.

- `cloudflareSessions(binding)` (`/server/stores/cloudflare`) keeps each account's session and its refresh lock in an `OAuthSessionStore` Durable Object (`/cloudflare`). Opt-in; `cloudflareKV` and custom stores keep working. It needs a Durable Object binding, a wrangler migration and the class exported from the Worker entry (`atproto-oauth cloudflare-entry`). Switching an app signs everyone out once; tokens are not migrated.
- `atproto.api.restoreSession(did)` restores any stored account's session, for bots and invite links.
- `atproto.api.getGrantInfo(did)` reports when a grant was issued and last refreshed, and estimates how long it stays usable from assumed server limits (`grantLifetimes` to override).
- Logout now deletes the stored session under the session lock and revokes the token afterwards, instead of holding the lock during the revocation request.
