---
'@svelte-atproto/oauth': minor
---

Add `await atproto.api.getLoginContext()` for scoping private server caches to the current request's restored login. It returns an opaque generation and the login expiry in Unix milliseconds, or `undefined` when unavailable.
