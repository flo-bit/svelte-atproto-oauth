---
"@svelte-atproto/oauth": minor
---

Pass the authorization server's OAuth error code through to the app.

Failed callbacks keep `?error=auth_denied|auth_failed` and add `&error_code=<code>` when the authorization server reported one (for example `invalid_scope`). A rejected authorization request makes `startLogin`/`requestPermissions` throw a 400 with `{ message, code? }`, and the `/client` helpers reject with an `Error` that has `code`. Descriptions are never passed on. Only codes defined by the OAuth specifications are passed on, and a code left in the return URL by an earlier attempt is removed.
