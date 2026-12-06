---
'@svelte-atproto/oauth': minor
---

Add delegated sessions: OAuth sessions on other accounts a signed-in person was approved for (a group, a shared account), through a second client beside the main one.

- `delegated: { scope, ... }` in `createAtprotoAuth` configures a second OAuth client with its own `client_id`, client metadata route and callback path. It shares the main client's key and JWKS, origin, request lock and network settings. `handle` serves its metadata; the callback is a route of the app. Without `delegated` nothing changes: the same routes, cookies and storage keys, and every store that was accepted before still is.
- `atproto.delegated.start({ account, scope?, returnTo?, state? })` starts an authorization for a DID or handle from a signed-in person's request. `finish()`, called from the app's callback route, completes it only for the person and browser that started it.
- `delegated.accept(grant)` decides whether a new grant is kept before anything is stored; a grant that is not kept is revoked, and a session already held stays as it was.
- `atproto.delegated.list()`, `has(account)`, `restore(account)` and `revoke(account)` act on the signed-in person's own sessions only. Sessions are stored per person and account, expire (`sessionTtl`, default 90 days after the last refresh), and follow the same locking and refresh rules as main sessions, including on `cloudflareD1Sessions`.
- A delegated session is never restored from the `did` cookie and its callback never signs the browser in. The person's `logout()` does not remove or revoke it; call `list()` and `revoke()` first for that.
- The shipped stores (`memory`, `cloudflareKV`, `cloudflareD1Sessions`, `upstashRedis`) gain `keys(prefix)`, which `list()` uses. A custom store needs the same method for `list()` only; the store types do not require it. A session store used for delegated sessions must not assume a key is a DID.
