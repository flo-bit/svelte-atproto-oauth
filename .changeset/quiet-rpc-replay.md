---
"@svelte-atproto/oauth": minor
---

Add `replayGrantedRpc` to `createAtprotoAuth` for optional standalone RPC permissions. Incremental requests replay selected tokens only while granted and declared, allow explicit retries after partial consent, and can retire former audiences without dropping unrelated grants. The default replay policy is unchanged.
