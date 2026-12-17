# @svelte-atproto/oauth

## 0.12.0

### Minor Changes

- cd37287: Add `replayGrantedScopes` to `createAtprotoAuth` for optional exact permissions such as a single Space grant. Selected tokens are left out of the default login request, count as granted only when the grant holds the same permission (any parameter order or encoding), and are replayed by incremental requests only while granted. Declined, dropped and retired tokens are no longer requested by unrelated upgrades; an explicit request retries. Combines with `replayGrantedRpc`. Also export `exactScope` and `hasExactScope` from `/permissions`.

  A selected token is checked on its own in mixed requests and alongside `requirements`. Retirement keeps a grant still covered by another declaration. A partially granted Space token stays protected; recover with a fresh explicit `startLogin`.

## 0.11.0

### Minor Changes

- dbe1e8d: Add `replayGrantedRpc` to `createAtprotoAuth` for optional standalone RPC permissions. Incremental requests replay selected tokens only while granted and declared, allow explicit retries after partial consent, and can retire former audiences without dropping unrelated grants. The default replay policy is unchanged.

## 0.10.0

### Minor Changes

- 35dc6f5: Add an optional `issuerMetadataCache` for public OAuth issuer metadata and a `cloudflareD1IssuerMetadata` adapter. Apply `d1IssuerMetadataSchema()` to the app database to share the existing two-minute discovery window across Worker restarts. Session storage and the default memory caches are unchanged.

## 0.9.0

### Minor Changes

- 67b17c1: Add `await atproto.api.getLoginContext()` for scoping private server caches to the current request's restored login. It returns an opaque generation and the login expiry in Unix milliseconds, or `undefined` when unavailable.

## 0.8.1

### Patch Changes

- 7e5af23: Server metadata and DPoP nonces are now kept per `createAtprotoAuth` instance instead of per request. A signed-in request no longer fetches the authorization server's metadata again, and its first request to the person's PDS is no longer refused once for a missing DPoP nonce. Only public server metadata (2 minutes) and nonces (1 minute) are kept, up to 500 servers each; sessions, keys and tokens are not.

## 0.8.0

### Minor Changes

- e391da5: Update `@atcute/*` to the `@atcute/lexicons` 3 line (`client` 6, `oauth-node-client` 3, `oauth-browser-client` 6, `identity-resolver` 3, `atproto`/`bluesky` 5). No API change; `parseUri` still returns `undefined` for anything but public `at://` URIs, and a replaced server grant is now revoked instead of left to expire.

## 0.7.0

### Minor Changes

- 0a44634: Add delegated sessions: OAuth sessions on other accounts a signed-in person was approved for (a group, a shared account), through a second client beside the main one.

  - `delegated: { scope, ... }` in `createAtprotoAuth` configures a second OAuth client with its own `client_id`, client metadata route and callback path. It shares the main client's key and JWKS, origin, request lock and network settings. `handle` serves its metadata; the callback is a route of the app. Without `delegated` nothing changes: the same routes, cookies and storage keys, and every store that was accepted before still is.
  - `atproto.delegated.start({ account, scope?, returnTo?, state? })` starts an authorization for a DID or handle from a signed-in person's request. `finish()`, called from the app's callback route, completes it only for the person and browser that started it.
  - `delegated.accept(grant)` decides whether a new grant is kept before anything is stored; a grant that is not kept is revoked, and a session already held stays as it was.
  - `atproto.delegated.list()`, `has(account)`, `restore(account)` and `revoke(account)` act on the signed-in person's own sessions only. Sessions are stored per person and account, expire (`sessionTtl`, default 90 days after the last refresh), and follow the same locking and refresh rules as main sessions, including on `cloudflareD1Sessions`.
  - A delegated session is never restored from the `did` cookie and its callback never signs the browser in. The person's `logout()` does not remove or revoke it; call `list()` and `revoke()` first for that.
  - The shipped stores (`memory`, `cloudflareKV`, `cloudflareD1Sessions`, `upstashRedis`) gain `keys(prefix)`, which `list()` uses. A custom store needs the same method for `list()` only; the store types do not require it. A session store used for delegated sessions must not assume a key is a DID.

## 0.6.0

### Minor Changes

- b71e7fc: Harden server OAuth against login CSRF and replay of old identity cookies.

  Bind login, signup, and permission callbacks to a per-flow HttpOnly browser cookie, verified before code exchange. Keep parallel tabs independent. Sign the login generation and an enforced expiration into session cookies; bind restoration, subsequent SDK reads, and logout to that generation. Preserve generation metadata across refreshes, including recoverable history-read failures.

  Existing DID-only cookies and unbound in-flight callbacks intentionally fail closed: users must sign in again and restart pending authorization flows. No storage migration or new binding is needed. Upgrade every instance; distributed deployments still require a distributed request lock and strongly consistent session/state storage. Browser-only authentication is unchanged.

- 46cf842: Fix name-based `cloudflareKV('BINDING_NAME')` lookup on SvelteKit 3 / `@sveltejs/adapter-cloudflare` 8 and stop using deprecated `$app/environment`.

  - Resolve named KV bindings from `event.platform.env` (SvelteKit 2), `cloudflare:workers` `env` (SvelteKit 3 / `workerd`), and `@sveltejs/adapter-cloudflare` 8's local platform proxy in `vite dev`/`vite preview`, without adding a static `cloudflare:workers` import that would break non-Cloudflare or SvelteKit 2 builds.
  - Stop silently falling back to in-memory storage outside dev: missing named KV bindings log an error once and reject store operations with `CloudflareKVBindingError`, and custom store factories returning `undefined`/`null` outside dev throw instead of falling back to memory.
  - Allow `readThroughCache`, `loadMiniDoc`, `loadHandle`, `loadBskyProfile`, and `loadBskyProfiles` to accept store factories like `cloudflareKV('PROFILE_CACHE')` directly.
  - Switch internal `$app/environment` imports to `$app/env` (eliminating SvelteKit 3's `app_environment_deprecated` warning) and update the `@sveltejs/kit` peer dependency range to `^2.63.0 || ^3.0.0`.

- 7b13987: Add a strongly consistent session store for Cloudflare on D1, with a distributed, fenced refresh lock, and APIs to act for a stored account.

  - `cloudflareD1Sessions(binding)` (`/server/stores/cloudflare`) keeps each account's session and its refresh lock in one row of a D1 table, always read from the primary. Opt-in; `cloudflareKV` and custom stores keep working. It needs a D1 database used for nothing else and the table from `d1SessionSchema()`; `pruneD1Sessions(db)` deletes sessions idle for 400 days. Switching an app signs everyone out once; tokens are not migrated. A missing binding rejects with `CloudflareD1BindingError`, a missing table or column with `D1SessionSchemaError`.
  - `atproto.api.restoreSession(did)` restores any stored account's session, for bots and invite links.
  - `atproto.api.getGrantInfo(did)` reports when a grant was issued and last refreshed, and estimates how long it stays usable from assumed server limits (`grantLifetimes` to override).
  - A restored session object now stays tied to the grant it was restored from. After a new login or a permission upgrade for that account, the old object's requests fail and it no longer reads, refreshes, overwrites or deletes the new grant. Restore per request.
  - Logout now deletes the stored session under the session lock and revokes the token afterwards, instead of holding the lock during the revocation request. If the stored session cannot be deleted, `logout()` throws a 503 and keeps the cookies instead of reporting success; the `/client` `logout()` helper rejects instead of redirecting whenever the request failed or the response was not a success. Handle the rejection.

- 9338e8a: Pass the authorization server's OAuth error code through to the app.

  Failed callbacks keep `?error=auth_denied|auth_failed` and add `&error_code=<code>` when the authorization server reported one (for example `invalid_scope`). A rejected authorization request makes `startLogin`/`requestPermissions` throw a 400 with `{ message, code? }`, and the `/client` helpers reject with an `Error` that has `code`. Descriptions are never passed on. Only codes defined by the OAuth specifications are passed on, and a code left in the return URL by an earlier attempt is removed.

## 0.5.0

### Minor Changes

- 09bd049: Browser OAuth: retain multiple accounts and switch between them. Adds an `accounts` store, `switchAccount(did)`, `logout({ did })`, `logoutAll()` and `AccountSwitchError`; the active account now stays in sync across tabs.

## 0.4.1

### Patch Changes

- ea428d9: Support SvelteKit 3 alongside SvelteKit 2. Widen the Kit peer dependency, infer hook types from the cross-version `sequence` API, and capture response cookies without replacing Kit 3's readonly `event.cookies` property. Preserve the original cookie methods after returned and thrown responses. Keep Kit 2-compatible environment imports via Kit 3's supported legacy runtime alias, with a type shim for library compilation.

  Run type checks, builds, and the full regression suite on both Kit majors in CI, and document Kit 3's declared environment variables and explicit subpath imports. Generated Kit 2/3 apps also exercise the server/browser entry points with production builds and HTTP preview smoke tests.

## 0.4.0

### Minor Changes

- b83ef16: Update all direct atcute dependencies to their latest releases, including oauth-browser-client 5.1.0, client 5.1.2, and lexicons 2.1.1. The wrapper API remains unchanged; real browser-SDK contract tests verify callback, restoration, refresh, reduced-grant, identity mismatch, and denial behavior against v5.

  Refresh development dependencies and transitive resolutions while retaining SvelteKit 2, TypeScript 6, and Changesets 2. Use Node 24 LTS development types and tsdown 0.23.

- b83ef16: Add shared network profiles and configurable PLC/actor/handle/DID resolution for server and browser OAuth, identity/repository helpers, external indexes, AppView, and CDN URLs.

  Isolated testnet profiles require explicit routing and origins, namespace helper caches and browser state, and fail closed rather than selecting production defaults. Sandbox-only transport/HTTP exceptions are separate from production configuration. Isolated browser OAuth requires an application assertion that external egress controls are active because the browser SDK cannot use the profile transport for OAuth/resource requests.

- b83ef16: Add `needsPermissions(result)` to the `/permissions` entry point. Recognize explicit insufficient-scope failures in atcute responses/errors and OAuth Bearer/DPoP challenges, without treating generic forbidden responses as missing scopes. Apps retain control over dialogs, authorization, and write retries.
- b83ef16: Add per-login scope overrides, incremental authorization helpers, conservative capability checks, sanitized permission snapshots, and explicit refresh support for server and browser OAuth. Preserve original permission-set requests separately from token grants and migrate legacy server scope cookies without mass logout.

  Valid sessions no longer sign out solely because configured scopes change. Scope removal does not revoke existing grants. Browser callbacks surface reduced grants explicitly because the underlying SDK stores the new session before returning it.

### Patch Changes

- b83ef16: Bind browser permission upgrades to a persistent login generation and coordinate lifecycle APIs across tabs with Web Locks. Logout waits for an in-flight callback and revokes/deletes its replacement before resolving; old upgrades cannot overwrite a later same-DID login. Failed remote revocation still removes the local session and generation.

  Existing browser sessions acquire a generation when starting an upgrade without inventing scope history. Callbacks without the initiating tab's pending authorization, and legacy unbound upgrades, fail closed and must be restarted. Browser OAuth requires a secure context with Web Locks, matching the browser SDK requirement.

- b83ef16: Deliver OAuth cookie mutations on responses returned directly from the SvelteKit handle hook. Use SvelteKit's public cookie serializer for logout deletions, legacy scope migration, and session cleanup; leave resolved routes and thrown redirects to SvelteKit to avoid duplicate headers.
- b83ef16: Bind server permission upgrades to a persistent login generation and serialize logout revocation/deletion with refreshes and authorization commits. Pending upgrades cannot recreate a logged-out session or overwrite a later login for the same DID. Failed remote revocation still deletes the local session, and rejected callbacks consume their state, revoke their new tokens, and do not issue login cookies.

  Session adapters must preserve the additional `svelteAtprotoSessionId` field alongside request history. Legacy sessions acquire it when starting an upgrade without inventing requested-scope history.

- b83ef16: Return undefined without network requests from all five Constellation backlinks helpers when the service is explicitly disabled outside isolated mode, whether configured per call or on a production network profile. Preserve fail-closed errors for disabled or missing services on isolated networks.
- b83ef16: Revalidate server callback error destinations after URL normalization, preventing dot-segment paths from becoming external scheme-relative redirects on denial, failure, or missing permissions.

  Browser authorization outcomes now survive a `returnTo` page reload through a one-time, tab-local handoff bound to the OAuth client, network profile, and current account. Initialization consumes the outcome on arrival; new authorization and logout clear pending outcomes.

- b83ef16: Production server clients now derive `client_id` and `jwks_uri` from the configured `metadataPath` and `jwksPath` instead of always using the default paths. Apps that customized either path get a new client ID matching the document they actually serve.

  A transient storage read failure during a server token refresh no longer revokes the freshly refreshed tokens; the session is kept and only its requested-scope history is dropped (recoverable with `previousScope`). Browser `getPermissions()`/`can()` notify `user` subscribers only when the session or permissions actually change, and a failed browser restore no longer clears another tab's newer current login. Server restore warnings include the error class name, and `api.requestPermissions` hides upstream errors like `startLogin`.

## 0.3.0

### Minor Changes

- 3b5e577: Upgrade to the latest atcute majors: `@atcute/client` v5, `@atcute/oauth-node-client` v2, `@atcute/oauth-browser-client` v4, `@atcute/identity-resolver` v2, `@atcute/lexicons` v2, `@atcute/atproto` v4, `@atcute/bluesky` v4.

  The public helper/server/browser/bsky API is unchanged. The one internal touch was `parseUri`: `@atcute/lexicons` v2's `parseResourceUri` now returns the parsed object directly (and throws on invalid input) instead of an `{ ok, value }` result. `parseUri` keeps the same contract — returns the parsed parts or `undefined` for invalid input — and the parsed result now also carries a `fragment` field.

## 0.2.0

### Minor Changes

- 4bdb9b2: Add Constellation backlinks helpers + per-host circuit breaker for microcosm calls.

  **Constellation (`/helper`)** — five new functions hitting [`constellation.microcosm.blue`](https://constellation.microcosm.blue/), the at-microcosm backlinks index:

  - `countBacklinks(target, { collection, path }, opts?)` — `Promise<number | undefined>`
  - `countDistinctBacklinkers(target, { collection, path }, opts?)` — distinct-DID count
  - `listBacklinks(target, source, { did?, limit?, reverse?, cursor? })` — paginated `{ records, cursor, total }`
  - `listDistinctBacklinkers(target, source, { limit?, cursor? })` — paginated `{ dids, cursor, total }`
  - `backlinksRollup(target, opts?)` — `{ [collection]: { [path]: { records, distinct_dids } } }`

  `target` is an AT URI or DID. `{ collection, path }` describes the linking record (e.g. `{ collection: 'app.bsky.feed.like', path: '.subject.uri' }` for like-counts; `{ collection: 'app.bsky.graph.follow', path: '.subject' }` for follower-counts). Pass `constellation: 'https://my.host'` to use a self-hosted instance.

  **`UfoOptions` / `ConstellationOptions` no longer accept `false`** — there's no fallback for either service (unlike slingshot, where `false` skips straight to PLC), so disabling the call just gave you `[]`/`undefined`, which is identical to not calling the function. The option is now just a URL override (`ufo?: string` / `constellation?: string`). `slingshot: false` keeps working since it has a real fallback.

  **Circuit breaker (internal)** — all microcosm calls (slingshot, UFO, constellation) now go through a per-host breaker: 3 consecutive failures (5xx, network errors, or 5s timeout) opens the circuit for 60s, then half-opens to test recovery. Slingshot outages now fail fast and immediately fall through to the existing PLC + `describeRepo` path instead of waiting on each request individually.

  No behavior change in the happy path. Existing `slingshot: false | string` and `ufo: false | string` options unchanged.

## 0.1.0

### Minor Changes

- 6ccfc2a: Add `@svelte-atproto/oauth/browser` entry — browser-only OAuth flow using `@atcute/oauth-browser-client`. For static-site deployments (GitHub Pages, Cloudflare Pages, etc.) where there's no server runtime: tokens live in browser localStorage, the DPoP key in IndexedDB, and the only thing that needs to be served is a prerendered `oauth-client-metadata.json`.

  Public API:

  ```ts
  import { createAtprotoBrowserAuth } from "@svelte-atproto/oauth/browser";

  export const atproto = createAtprotoBrowserAuth({
    origin: "https://my-app.example",
    scope: "atproto",
    signupPDS: "https://pds.rip/",
  });

  // In root +layout.svelte:
  import { onMount } from "svelte";
  onMount(() => atproto.init());

  // In components:
  $atproto.user; // Readable<UserState> — { did, agent, client, isLoggedIn, isInitializing }
  atproto.login(handle);
  atproto.signup();
  atproto.logout();

  // In src/routes/oauth-client-metadata.json/+server.ts:
  import { atproto } from "$lib/atproto";
  import { json } from "@sveltejs/kit";
  export const prerender = true;
  export const GET = () => json(atproto.metadata);
  ```

  Reactivity is via `svelte/store` `writable` so the entry works without preprocessor configuration. In dev, the lib uses a loopback `client_id` automatically — no public URL or metadata route required for local testing.

## 0.0.2

### Patch Changes

- 4593942: test changeset release
