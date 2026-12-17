---
"@svelte-atproto/oauth": minor
---

Add `replayGrantedScopes` to `createAtprotoAuth` for optional exact permissions such as a single Space grant. Selected tokens are left out of the default login request, count as granted only when the grant holds the same permission (any parameter order or encoding), and are replayed by incremental requests only while granted. Declined, dropped and retired tokens are no longer requested by unrelated upgrades; an explicit request retries. Combines with `replayGrantedRpc`. Also export `exactScope` and `hasExactScope` from `/permissions`.

A selected token is checked on its own in mixed requests and alongside `requirements`. Retirement keeps a grant still covered by another declaration. A partially granted Space token stays protected; recover with a fresh explicit `startLogin`.
