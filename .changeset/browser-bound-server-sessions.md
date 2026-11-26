---
"@svelte-atproto/oauth": patch
---

Harden server OAuth against login CSRF and replay of old identity cookies.

Bind login, signup, and permission callbacks to a per-flow HttpOnly browser cookie, verified before code exchange. Keep parallel tabs independent. Sign the login generation and an enforced expiration into session cookies; bind restoration, subsequent SDK reads, and logout to that generation. Preserve generation metadata across refreshes, including recoverable history-read failures.

Existing DID-only cookies and unbound in-flight callbacks intentionally fail closed: users must sign in again and restart pending authorization flows. No storage migration or new binding is needed. Upgrade every instance; distributed deployments still require a distributed request lock and strongly consistent session/state storage. Browser-only authentication is unchanged.
