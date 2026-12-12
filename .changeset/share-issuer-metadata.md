---
"@svelte-atproto/oauth": minor
---

Add an optional `issuerMetadataCache` for public OAuth issuer metadata and a `cloudflareD1IssuerMetadata` adapter. Apply `d1IssuerMetadataSchema()` to the app database to share the existing two-minute discovery window across Worker restarts. Session storage and the default memory caches are unchanged.
