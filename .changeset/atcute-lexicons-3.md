---
'@svelte-atproto/oauth': minor
---

Update `@atcute/*` to the `@atcute/lexicons` 3 line (`client` 6, `oauth-node-client` 3, `oauth-browser-client` 6, `identity-resolver` 3, `atproto`/`bluesky` 5). No API change; `parseUri` still returns `undefined` for anything but public `at://` URIs, and a replaced server grant is now revoked instead of left to expire.
