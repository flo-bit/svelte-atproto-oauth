---
"@svelte-atproto/oauth": patch
---

Fix name-based `cloudflareKV('BINDING_NAME')` lookup on SvelteKit 3 / `@sveltejs/adapter-cloudflare` 8 and stop using deprecated `$app/environment`.

- Resolve named KV bindings from `event.platform.env` (SvelteKit 2), `cloudflare:workers` `env` (SvelteKit 3 / `workerd`), and `@sveltejs/adapter-cloudflare` 8's local platform proxy in `vite dev`/`vite preview`, without adding a static `cloudflare:workers` import that would break non-Cloudflare or SvelteKit 2 builds.
- Stop silently falling back to in-memory storage outside dev: missing named KV bindings log an error once and reject store operations with `CloudflareKVBindingError`, and custom store factories returning `undefined`/`null` outside dev throw instead of falling back to memory.
- Allow `readThroughCache`, `loadMiniDoc`, `loadHandle`, `loadBskyProfile`, and `loadBskyProfiles` to accept store factories like `cloudflareKV('PROFILE_CACHE')` directly.
- Switch internal `$app/environment` imports to `$app/env` (eliminating SvelteKit 3's `app_environment_deprecated` warning) and update the `@sveltejs/kit` peer dependency range to `^2.63.0 || ^3.0.0`.
