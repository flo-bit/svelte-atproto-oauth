---
'@svelte-atproto/oauth': patch
---

Server metadata and DPoP nonces are now kept per `createAtprotoAuth` instance instead of per request. A signed-in request no longer fetches the authorization server's metadata again, and its first request to the person's PDS is no longer refused once for a missing DPoP nonce. Only public server metadata (5 minutes) and nonces (1 minute) are kept, up to 500 servers each; sessions, keys and tokens are not.
