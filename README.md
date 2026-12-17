# `@svelte-atproto/oauth`

atproto OAuth for SvelteKit — confidential or loopback OAuth client, with pluggable session storage and slingshot/UFO integration for fast identity + firehose lookups.

```sh
pnpm add @svelte-atproto/oauth
```

For one-shot setup of a fresh SvelteKit project, use the [`@svelte-atproto/sv`](https://www.npmjs.com/package/@svelte-atproto/sv) add-on:

```sh
npx sv add @svelte-atproto
```

Supports SvelteKit 2 (`>=2.63.0`) and 3 with Svelte 5.

## Quick start (manual)

The example below uses Kit 2 imports. For Kit 3, see the environment declarations and imports below.

```ts
// src/lib/atproto/index.ts
import { createAtprotoAuth } from '@svelte-atproto/oauth/server';
import { cloudflareKV } from '@svelte-atproto/oauth/server/stores/cloudflare';
import { env } from '$env/dynamic/private';

export const atproto = createAtprotoAuth({
  origin: env.ORIGIN,
  cookieSecret: env.COOKIE_SECRET,
  clientAssertionKey: env.CLIENT_ASSERTION_KEY,
  scope: 'atproto',
  sessions: cloudflareKV('OAUTH_SESSIONS'),
  states: cloudflareKV('OAUTH_STATES', { ttl: 600 })
});
```

```ts
// src/hooks.server.ts
import { atproto } from '$lib/atproto';
export const handle = atproto.handle;
```

```ts
// src/app.d.ts
import type { OAuthSession, Client, Did } from '@svelte-atproto/oauth/server';

declare global {
  namespace App {
    interface Locals {
      session: OAuthSession | null;
      client: Client | null;
      did: Did | null;
    }
  }
}
export {};
```

### SvelteKit 3

Declare the private environment variables in `src/env.ts` (`src/env.js` in a JavaScript project):

```ts
import { defineEnvVars } from '@sveltejs/kit/env';

export const variables = defineEnvVars({
  ORIGIN: {},
  COOKIE_SECRET: {},
  CLIENT_ASSERTION_KEY: {}
});
```

In the auth config, replace the `$env/dynamic/private` import with named imports and use those values directly:

```ts
import { ORIGIN, COOKIE_SECRET, CLIENT_ASSERTION_KEY } from '$app/env/private';
// createAtprotoAuth({ origin: ORIGIN, cookieSecret: COOKIE_SECRET, clientAssertionKey: CLIENT_ASSERTION_KEY, ... })
```

Use explicit subpath imports instead of `$lib`, including the index filename:

```ts
// src/hooks.server.ts
import { atproto } from '#lib/atproto/index.js';
export const handle = atproto.handle;
```

Declare `UPSTASH_REDIS_REST_URL` and `UPSTASH_REDIS_REST_TOKEN` too if using Upstash. The add-on handles these differences automatically for both Kit majors.

### Secrets

Generate dev secrets (both Kit versions):

```sh
npx atproto-oauth setup   # writes COOKIE_SECRET + CLIENT_ASSERTION_KEY into .env
```

That's it. `atproto.handle` mounts:

- `GET /oauth-client-metadata.json` — OAuth client metadata
- `GET /oauth/jwks.json` — JWKS
- `GET /oauth/callback` — completes the OAuth round-trip
- `POST /oauth/login` — start a login (returns `{ url }`)
- `POST /oauth/logout` — revoke + clear cookies
- `POST /oauth/permissions` — request additional scopes without dropping previous request tokens

With `delegated` configured (see [Delegated sessions](#delegated-sessions)) it also mounts that client's metadata; its callback is a route of your own.

Per request, `event.locals.{ did, session, client }` is populated for any signed-in user.

## Entry points

| Subpath | What it ships |
|---|---|
| `/server` | `createAtprotoAuth`, types — server (confidential / loopback) flow |
| `/server/stores/memory` | `memory()` |
| `/server/stores/cloudflare` | `cloudflareKV(bindingName \| namespace, opts?)`, `cloudflareD1Sessions(bindingName \| database, opts?)`, `d1SessionSchema()`, `pruneD1Sessions(database)`, `cloudflareD1IssuerMetadata(bindingName \| database, { namespace })`, `d1IssuerMetadataSchema()` |
| `/server/stores/upstash` | `upstashRedis({ url, token })` |
| `/client` | `login(handle, options?)`, `signup(options?)`, `requestPermissions(scope, options?)`, `logout()` — helpers for the **server** flow |
| `/browser` | `createAtprotoBrowserAuth` — full **browser-only** flow for static-site deploys (GH Pages, etc.) |
| `/permissions` | Pure `hasCapability`, `hasScopes`, `needsPermissions`, normalization and incremental-request utilities |
| `/network` | Shared endpoint profiles and actor/handle/DID resolver factories |
| `/helper` | atproto utilities (handle/PDS resolution, listRecords, getRecord, …) |
| `/bsky` | bsky-specific (`loadBskyProfile`, `loadBskyProfiles`, CDN URL, …) |

## Server API

`createAtprotoAuth(config)` returns:

```ts
atproto.handle                    // mount as your SvelteKit `handle`
atproto.handlers.{metadata,jwks,callback,login,permissions,logout}  // raw RequestHandlers
atproto.api.startLogin({ handle?, signup?, scope?, returnTo? })  // → { url }
atproto.api.requestPermissions({ scope, requirements?, previousScope?, returnTo? }) // → { url: string | null }
atproto.api.getPermissions({ refresh? }) // → { did, requestedScope, grantedScope }
atproto.api.can({ type: 'repo', collection, action: 'create' }) // → boolean
atproto.api.logout()              // deletes the stored session, revokes it, clears cookies
atproto.api.getSession()          // → { did, session, client } from event.locals
await atproto.api.getLoginContext() // → { generation: string, expiresAt: number } | undefined
atproto.api.restoreSession(did)   // → { did, session, client } | null, for any stored account
atproto.api.getGrantInfo(did)     // → issue/refresh times and lifetime estimates, or null
atproto.delegated.{start,finish,list,has,restore,revoke}  // sessions on accounts the signed-in person was approved for
```

`logout()` deletes the stored session first and revokes the grant at the authorization server afterwards. If the stored session could not be deleted (session store unreachable, lock busy) it throws a 503 and leaves the cookies in place, so the person is not told they signed out while `restoreSession(did)` would still work; A failed revocation is logged and does not fail the logout. If the session was read but deleting it then failed, the grant is still revoked at the authorization server and the call still fails. The `/client` `logout()` helper rejects instead of redirecting whenever the request failed or the response was not a success, including a network error; catch it and tell the person they may still be signed in.

`returnTo` must be a local absolute path (for example `/compose?draft=1`); unsafe paths are rejected. It is stored per authorization flow, so tabs cannot overwrite each other's destinations. The hook delivers cookie changes on intercepted responses, including logout deletions.

Every server login, signup, and permission upgrade is bound to the initiating browser with a random, HttpOnly, SameSite=Lax cookie (10-minute lifetime; Secure and `__Host-` prefixed in production). Separate cookies let parallel flows complete in either order. Callbacks must return to the same browser and app host; copying a callback URL to another browser is rejected before code exchange without consuming the original flow. Allow cookies and preserve `Set-Cookie` headers when proxying auth endpoints.

Signed session cookies include a login-generation identifier and a server-checked expiry, not just a DID. Restoration and SDK token reads require the stored generation to match. Logout and a subsequent login cannot revive an old cookie, and a stale cookie cannot log out the replacement session. Session storage remains keyed by DID: a new login or permission upgrade for the same DID replaces that account's previous login, including in other browsers, and revokes the grant it replaced. Permission upgrades and token refreshes preserve the current generation. These guarantees require the locking and storage consistency described below.

`POST /oauth/login` accepts `scope` in JSON or repeated form fields. `POST /oauth/permissions` accepts `{ scope, requirements?, previousScope?, returnTo? }` and returns `{ url: string | null }`.

### Scoping a private server cache

Call `await atproto.api.getLoginContext()` after this instance's hook restores the request. Skip the cache on `undefined` (no restored login, logout or expiry). The opaque `generation` partitions entries by login, even for successive logins by the same DID. It survives refresh and permission upgrades, so check permissions separately. `expiresAt` is the validated login deadline in Unix milliseconds, **not** token or grant expiry. Cap reuse by the earliest applicable deadline.

This is a request snapshot, not authorization or a live revocation check. It makes no storage or network calls and cannot detect another request signing out mid-flight. `restoreSession(did)` does not populate it. Keep the result server-side; if a browser needs a correlation hint, derive a separate purpose-specific hash that includes the viewer and resource. Never put personalized responses in a shared public cache.

### Config (selected fields)

| Field | Default | Notes |
|---|---|---|
| `origin` | — | Required outside dev. Empty in dev → loopback (`http://127.0.0.1:5173`) |
| `cookieSecret` | — | Required outside dev. HMAC for signed cookies |
| `clientAssertionKey` | — | JSON-encoded JWK; required when `origin` is set |
| `scope` | `'atproto'` | String or `string[]`. Use atcute's `scope.repo({...})` helpers |
| `signupPDS` | — | Set to a PDS URL to enable signup; unset = signup disabled |
| `sessions` | in-memory | Any `Store<Did, StoredSession>` |
| `states` | in-memory (10m TTL) | Any `Store<string, StoredState>` |
| `redirectPath` / `metadataPath` / `jwksPath` / `loginPath` / `logoutPath` / `permissionsPath` | `/oauth/...` | Override path defaults |
| `requestLock` | Process-local lock | Multi-worker deployments need a distributed lock **and strongly consistent session storage**; on Cloudflare use `cloudflareD1Sessions` instead |
| `grantLifetimes` | Reference PDS limits | Limits assumed by `getGrantInfo` for an authorization server |
| `delegated` | — | A second client for sessions on other accounts; see [Delegated sessions](#delegated-sessions) |
| `plc` / `doh` | Public PLC / Cloudflare DoH | Override identity endpoints |
| `actorResolver` / `handleResolver` / `didDocumentResolver` | Local resolution | Inject atcute-compatible resolvers; actor override failures do not retry the defaults |
| `fetch` / `network` | Global fetch / public endpoints | Custom server transport or shared network profile (configure transport on the profile when using both) |

## Network configuration and private testnets

Server OAuth, browser identity resolution, `/helper`, and `/bsky` share endpoint/resolver configuration. For a simple override, pass `plc`, `doh`, or an atcute-compatible `actorResolver` directly. A shared `/network` profile also configures Slingshot, UFO, Constellation, AppView, and CDN.

Production profiles retain public defaults. **Use `mode: 'isolated'` for a private testnet**: missing services fail when used rather than selecting public defaults; origins discovered from DID/OAuth metadata must be allowed; redirects and URL credentials are rejected. Private DNS misses do not fall through to public well-known resolution. Disabled/unavailable external helpers and AppView errors throw instead of silently returning empty data or using public fallbacks.

```ts
import { createAtprotoNetwork } from '@svelte-atproto/oauth/network';
import { createAtprotoAuth } from '@svelte-atproto/oauth/server';
import { getRecord } from '@svelte-atproto/oauth/helper';
import { loadBskyProfile } from '@svelte-atproto/oauth/bsky';

const network = createAtprotoNetwork({
  mode: 'isolated',
  namespace: 'devnet-v1',
  allowedOrigins: [
    'https://plc.sandbox.test', 'https://dns.sandbox.test',
    'https://pds.sandbox.test', 'https://as.sandbox.test',
    'https://appview.sandbox.test', 'https://cdn.sandbox.test'
  ],
  plc: 'https://plc.sandbox.test',
  doh: 'https://dns.sandbox.test/dns-query',
  slingshot: false, // use the configured DID resolver + private PDS
  ufo: false,
  constellation: false,
  appview: 'https://appview.sandbox.test',
  cdn: 'https://cdn.sandbox.test'
});

const auth = createAtprotoAuth({ network, cookieSecret: env.COOKIE_SECRET });
const record = await getRecord({ did, collection: 'app.example.post', network });
const profile = await loadBskyProfile(did, { network });
```

Supply private UFO/Constellation URLs instead of `false` when those services exist. An isolated profile needs PLC and DoH unless the corresponding resolver (or complete `actorResolver`) is supplied. Explicit per-call service overrides must still satisfy the profile's origin restrictions. A supplied resolver/client/transport is trusted application code; route its own requests through the guarded transport too.

Cache and browser-storage keys are namespaced. **Use separate server session/state stores, app origins/cookies, and credentials for each network**; the profile does not rename your storage adapter's keys or change an OAuth client ID. Changing public endpoints alone is not isolation.

### Browser and sandbox security boundaries

The browser SDK has no custom-fetch hook for OAuth metadata, token, or authenticated-resource requests. Isolated browser auth therefore requires `assertBrowserEgress(): void` in `BrowserAuthConfig`: your callback must verify that restrictive CSP/test-harness network controls are active and throw otherwise. It is checked before initialization, authorization, refresh, and signout; it does **not** install a firewall. Without the callback, isolated browser auth refuses configuration. Include fetch, WebSocket, redirects/navigation, and image/CDN requests in your test-harness policy. SDK OAuth configuration is browser-global; use separate browser contexts/origins for different networks.

Sandbox-only transport/private-address exceptions belong under the isolated profile's `sandbox`, never production config. `sandbox.fetch` supplies a test transport (for example one that explicitly permits your private IPs); `sandbox.httpOrigins` permits HTTP only for exact origins also listed in `allowedOrigins`. These options do not disable upstream OAuth HTTPS/metadata checks. Prefer trusted local HTTPS.

Origin checks are **not** a DNS/IP-level SSRF firewall. Preserve your production transport's private-address restrictions; enforce DNS/IP and all application egress policy at the transport/harness layer. This package does not configure Contrail's Jetstream/relay/repository-discovery infrastructure.

## Progressive permissions

Configured `scope` accepts a space-separated string or array, declares all requestable tokens, and remains the default login request. Requests must include `atproto`; per-login overrides request exactly the supplied subset. An omitted handle uses the signed-in DID; `requestPermissions` always targets that account.

```ts
// In createAtprotoAuth config: scope: ['atproto', 'repo:app.bsky.feed.post']
const login = await atproto.api.startLogin({ handle, scope: 'atproto', returnTo: '/compose' });
// Redirect to login.url. Later, when the user wants to post:

if (!await atproto.api.can({ type: 'repo', collection: 'app.bsky.feed.post', action: 'create' })) {
  const { url } = await atproto.api.requestPermissions({
    scope: 'repo:app.bsky.feed.post',
    returnTo: '/compose'
  });
  // Redirect if url is non-null; re-check permissions after returning.
}
```

`getPermissions()` returns `{ did, requestedScope, grantedScope }`:

- **Declared:** configured tokens the app may request.
- **Requested:** tokens from the completed authorization, including `include:` references; `null` if legacy history is unknown.
- **Granted:** the current token's actual permissions. Only these are evidence of access.

Incremental requests retain previous **request tokens** and add the new ones; they do not copy expanded grants or request every configured scope. `getPermissions({ refresh: true })` or `can(capability, { refresh: true })` forces refresh, which may pick up changed permission-set contents. AS caching can delay updates.

### Optional standalone RPCs (server only)

By default, even a declined token stays in request history. To ask for an optional RPC again only on an explicit feature action, list its concrete request token in `replayGrantedRpc` on `createAtprotoAuth`:

```ts
const submit = 'rpc:app.example.submit?aud=did:web:api.example.com%23svc';
const former = 'rpc:app.example.submit?aud=did:web:old.example.com%23svc';
const auth = createAtprotoAuth({
  ...config,
  scope: ['atproto', submit],
  replayGrantedRpc: [submit, former]
});
// Always pass an explicit baseline to login and signup. The default is still all of scope.
await auth.api.startLogin({ handle, scope: 'atproto' });
// Later, only when the person explicitly continues:
await auth.api.requestPermissions({ scope: submit });
```

- Use one standalone RPC per entry: one method and one DID audience with service fragment. The `/permissions` helper `standaloneRpc(token)` returns that capability or `null`. Wildcards, multiple methods, extra parameters and `include:` references are not selectors. Matching uses the decoded method and audience; requests use the exact declared spelling.
- `requestPermissions` replays selected history (including `previousScope`) only while declared and covered by the current grant. An explicit addition must still be declared. The callback checks again under the session lock. After partial consent, new `requestedScope` history omits declined selected RPCs. Existing history is filtered at upgrade time, not rewritten on read. This does not enforce a UI gesture: control which actions supply additional scopes.
- On rotation or disablement, remove old tokens from `scope` but **keep them in `replayGrantedRpc`** on all instances while old sessions can exist. This lets a subsequent upgrade drop a retired standalone grant with matching stored request history. It does not revoke access. Other grants, including composite grants and grants without matching standalone history, remain protected. Do not select RPCs shared with permission sets: expanded grants do not identify their source. Overlapping declarations, unknown history or stale in-flight requests may require recovery or a fresh authorization.
- Deploy consistently before enabling the feature. Restart stale flows rather than editing stored history. No store migration is required. This policy does not change browser-only or delegated auth, login requests, or the pure `upgradeScope` helper.

### Optional exact permissions (server only)

`replayGrantedScopes` applies the same policy to any single permission token, for example a narrowly targeted Space grant. Only the exact permission counts:

```ts
const report = 'space:app.example.inbox?authority=did:plc:team&skey=self&collection=app.example.report&action=create';
const auth = createAtprotoAuth({
  ...config,
  scope: ['atproto', 'repo:app.example.post', report],
  replayGrantedScopes: [report] // plus retired ones
});
await auth.api.startLogin({ handle }); // requests atproto repo:app.example.post
await auth.api.requestPermissions({ scope: report }); // only on the explicit action
```

- Selected tokens are left out of the default login request (when `scope` is omitted) but stay in client metadata. Explicit login scopes are sent unchanged. This is a request policy, not gesture enforcement: only pass a selected token as an explicit scope from the intended action.
- A grant matches only if it is the same token after normalizing parameter order, duplicate values and percent-encoding. For `repo`, `rpc`, `blob`, `account` and `identity`, the positional and named forms of the primary value are also equal. For other resources, including `space`, they are not: `space:x` and `space?type=x` are different, so such a respelling fails closed. A broader, narrower or partially granted token never matches, so the feature is not treated as granted and is not replayed. `exactScope(token)` from `/permissions` returns the identity used.
- Each entry must be one token without whitespace or `*`. `atproto`, `transition:`, `include:` and syntactically malformed tokens are rejected, as is a token also selected by `replayGrantedRpc` or matching two declarations. This is a syntax check, not validation of unknown resources' parameters. The two options can be combined.
- A selected token passed to `requestPermissions` is checked on its own, also with `requirements` or other tokens in the same request: the call skips authorization, and the callback reports success, only if the exact permission is held.
- History, explicit retry, stale-upgrade, conservation and retirement rules are those of `replayGrantedRpc` above, with exact matching instead of coverage. A grant returned in an equivalent spelling is conserved on later upgrades. Retirement does not drop a grant that another declaration still covers; overlap between opaque tokens such as Space grants cannot be detected, so avoid overlapping Space declarations.
- **Partial consent recovery.** A partial grant of a selected token (for example one of two collections) is reported as `permissions_missing` and leaves request history, but it stays in the grant, where it is protected like any other opaque token. Later upgrades, including an explicit retry, then fail with `auth_failed` unless the server returns that partial token again. Recover with a fresh explicit authorization, `startLogin({ handle, scope: [...] })` with the full desired scope, rather than `requestPermissions`. Omitting or declining the token entirely does not have this problem.

### Permission sets and capability checks

An `include:` reference is not proof of its contents. Supply concrete `requirements` to skip consent when the feature is already granted:

```ts
// Also declare 'include:app.bsky.authManageProfile' in configured scope.
const { url } = await atproto.api.requestPermissions({
  scope: 'include:app.bsky.authManageProfile',
  requirements: [{ type: 'repo', collection: 'app.bsky.actor.profile', action: 'update' }]
});
```

Declaring a set does not separately declare its expanded collection tokens. The AS resolves sets; this package checks the granted scope conservatively. `can()` supports:

```ts
{ type: 'repo', collection: 'app.bsky.feed.post', action: 'create' } // create/update/delete
{ type: 'blob', mimeType: 'image/png' }
{ type: 'rpc', lxm: 'app.bsky.feed.getTimeline', aud: 'did:web:api.bsky.app#bsky_appview' }
{ type: 'account', attr: 'email', action: 'read' } // email/repo/status; read/manage
{ type: 'identity', attr: 'handle' } // or '*'
```

For checks without a session, import `hasCapability(grantedScope, capability)` or `hasScopes(grantedScope, requiredScope)` from `/permissions`. Unknown/attenuated syntax fails closed: `false` can mean "not provable," not necessarily a PDS denial. Checks are advisory; the PDS enforces authorization.

### Client helpers and upgrade outcomes

For server OAuth, `/client` exports `login(handle, { scope, returnTo })`, `signup({ scope, returnTo })`, and `requestPermissions(scope, { requirements?, previousScope?, returnTo? })`. Login can omit the handle when signed in. Helpers navigate for authorization and return without navigation for an already-granted request.

Browser-only auth uses `login(handle, options)`, `signup(options)`, `requestPermissions(scope, options)`, and the same `can`/`getPermissions` methods. Its user store exposes `permissions` and `authorizationError`: `denied`, `failed`, `identity_mismatch`, `stale_upgrade`, `reduced_grant`, or `permissions_missing`. Reads/refreshes do not clear an upgrade error. When `returnTo` reloads another page, the outcome is handed off once through tab-local storage and exposed by `init()` on arrival; a later initialization or new authorization clears it.

Denial preserves the previous session. Server and browser permission upgrades are bound to the login that initiated them: logout invalidates pending upgrades, including when the same account subsequently logs in again. Browser lifecycle APIs use a shared Web Lock across tabs and require a secure context (as does the browser SDK). If a browser token exchange is already in flight, logout waits for its commit and then revokes/deletes the replacement before resolving. These guards coordinate this package's APIs, not arbitrary writes or direct operations on the underlying SDK. Server multi-worker deployments require the distributed lock and strongly consistent storage described above.

Server callbacks report `auth_denied`, `auth_failed`, or `permissions_missing` in `?error=`. When the authorization server itself reported an OAuth error, its code is added as `&error_code=` (for example `error=auth_failed&error_code=invalid_scope`), so an app can retry a login with fewer scopes. The same code is available when the authorization request is rejected before the redirect: `startLogin`/`requestPermissions` throw a 400 whose body is `{ message, code? }`, and the `/client` helpers reject with an `Error` carrying `code`. Only the code is passed on, never the description, and only if it is one of the codes defined by the OAuth specifications (RFC 6749, PAR, DPoP, OpenID Connect); anything else a server sends is dropped. It is absent when the failure was local (network, state, storage), and a code left in the return URL by an earlier attempt is removed. Treat it as a hint from a remote server, not as proof. Preserve drafts and re-check capabilities after returning. Missing-permission failures do not trigger automatic redirects or write retries; the app decides whether to show a dialog or offer an upgrade. A 403 alone does not prove a missing scope. The browser SDK commits replacement grants before returning, so a reduced grant remains the **actual new session** with `reduced_grant`, not a rolled-back grant. Offer a recovery option. Neither mode can prevent the AS from invalidating older tokens.

### Handling a failed write

`needsPermissions(result)` recognizes explicit insufficient-scope failures in an atcute response, a caught `ClientResponseError` (when using atcute's `ok()` helper), or a fetch `Response` with a matching `WWW-Authenticate` challenge. It returns a boolean without reading response bodies or starting authorization:

```ts
import { needsPermissions } from '@svelte-atproto/oauth/permissions';

const result = await client.post('com.atproto.repo.createRecord', { input });
if (needsPermissions(result)) {
  // Show your own dialog. Its "Enable posting" button can call:
  // requestPermissions('repo:app.bsky.feed.post', {
  //   requirements: [{ type: 'repo', collection: 'app.bsky.feed.post', action: 'create' }]
  // });
} else if (!result.ok) {
  // Handle the ordinary write error.
}
```

Only explicit `insufficient_scope`/`InsufficientScope` errors on 401/403 responses or Bearer/DPoP insufficient-scope challenges match. Generic 403s, message text, and expired-token errors do not. `false` means no recognized scope-failure signal, not proof that the grant is sufficient. Your app chooses the required scope, UI, and whether to retry after reauthorization.

### Upgrading existing apps

**Server security upgrade:** existing DID-only session cookies are deliberately rejected; users must sign in again. In-flight authorization flows without a browser binding must also be restarted. Do not add a compatibility fallback that accepts old cookies or callbacks: it would preserve the vulnerabilities this change closes. No store migration, secret rotation, or new binding is required. Deploy the new version to every instance; older instances still accept the old cookies. This does not solve eventual consistency or distributed-lock requirements.

Generation-bound sessions do not sign out just because configured scopes change. Legacy server scope-history cookies can still migrate for an otherwise valid generation-bound session. Existing browser sessions acquire a login generation when starting their first upgrade, without inventing requested-scope history. Browser callbacks must return to the initiating tab with its pending authorization intact; callbacks without that state and old unbound upgrade flows fail closed and must be restarted. If an incremental request raises `PermissionHistoryUnavailableError`, provide `previousScope` with the known original request, or explicitly log in with the full desired scope; expanded sets cannot safely reconstruct legacy history.

Removing a declaration does not revoke existing access. By default, an upgrade retaining a no-longer-declared token fails validation rather than silently dropping it. See `replayGrantedRpc` and `replayGrantedScopes` above for the narrow server opt-ins. Loopback client IDs embed scopes, so changing declarations during development can still invalidate old refresh tokens.

**Logout can fail, with every store:** `atproto.api.logout()` throws a 503 when the stored session could not be deleted, and the `/client` `logout()` helper rejects (and does not redirect) when the request failed or the response was not a success. Earlier versions cleared the cookies and redirected regardless. Handle the rejection, for example `logout().catch(() => (message = 'Could not sign out. Try again.'))`; a bare `onclick={logout}` leaves an unhandled rejection.

After upgrading from 0.3.x, remove hooks that manually append `oauth_return_to` and keep passing `returnTo`. Existing scaffolded apps also need the hardened login-page return-path validator; updating the addon does not rewrite generated files.

## Delegated sessions

For acting as another account that the signed-in person was approved for: a group, an organization's account, a shared account. The person approves your app once at that account's authorization server; your server keeps an OAuth session on the account, stored under the person, and uses it on that person's requests. The browser stays signed in as the person and never becomes the other account.

```ts
// src/lib/atproto/index.ts
export const atproto = createAtprotoAuth({
  // ... the main client, as before
  delegated: {
    scope: ['atproto', 'repo:app.example.event'],
    // Runs before anything is stored. Return true to keep the grant.
    accept: ({ scope }) => scope.includes('repo:app.example.event') || { reject: 'cannot-post' }
  }
});
```

```ts
// A form action or remote function of a signed-in person. Decide first which accounts they may link.
const { url } = await atproto.delegated.start({ account: 'team.example.com', returnTo: '/team' });
redirect(303, url);

// src/routes/oauth/delegated/callback/+server.ts: where the authorization server returns to.
export async function GET() {
  const result = await atproto.delegated.finish();
  if (result.ok) redirect(303, result.returnTo ?? '/team');
  redirect(303, `/team?error=${result.reason}`);
}

// Later, on that person's requests:
const accounts = await atproto.delegated.list();           // Did[]
const team = await atproto.delegated.restore(accounts[0]); // { did, owner, session, client } | null
if (team) await team.client.post('com.atproto.repo.createRecord', { input });
await atproto.delegated.revoke(accounts[0]);
```

This is a second OAuth client beside the main one. It has its own `client_id` (its metadata URL) and callback, and shares the main client's key and JWKS, `origin`, `requestLock` and network settings. `atproto.handle` mounts one route for it:

- `GET /oauth/delegated/client-metadata.json`: the client metadata

The other two are yours:

- **The callback** (`redirectPath`, default `/oauth/delegated/callback`) is a route of your app that calls `finish()` and sends the person on, as above. The library does not serve it: where to go after each outcome is your app's to say. Without that route the authorization server returns to a 404.
- **Starting a flow.** Which accounts a person may link is your decision, so call `start()` from your own code. Put it behind a POST: a form action or a remote function, never a GET that takes the account from the URL. Such a link would let anyone send a signed-in person to an approval page for an account of the sender's choosing.

**Signing out does not end delegated sessions.** `api.logout()` ends the person's own session only. It neither removes nor revokes their delegated sessions, which are available again as soon as that person signs in again, in any browser. If signing out should end your app's access to those accounts too, revoke them first:

```ts
for (const account of await atproto.delegated.list()) await atproto.delegated.revoke(account);
await atproto.api.logout();
```

| `delegated` field | Default | Notes |
|---|---|---|
| `scope` | — | Required. Everything this client may request; must include `atproto`. `start({ scope })` can ask for less |
| `metadataPath` / `redirectPath` | `/oauth/delegated/client-metadata.json`, `/oauth/delegated/callback` | Must differ from every main path. `redirectPath` is served by your own route |
| `metadata` | — | `client_name`, `client_uri`, `logo_uri`, `policy_uri`, `tos_uri`, shown by the authorization server. Absolute URLs. Not used by the loopback client |
| `sessions` | the main `sessions` store | A store of their own for delegated sessions, for example `cloudflareKV('OAUTH_SESSIONS', { ttl })` or a second D1 table |
| `sessionTtl` | 90 days | Seconds a session stays usable after it was stored or last refreshed |
| `network` | the main network settings | A network profile for this client's requests, for example one with a time limit |
| `accept` | keep every grant | See below |

### API

```ts
atproto.delegated.start({ account, scope?, returnTo?, state? }) // → { url }
atproto.delegated.finish(params?)   // → DelegatedResult, in your callback route
atproto.delegated.list()            // → Did[], no session is restored or refreshed
atproto.delegated.has(account)      // → boolean, one store read
atproto.delegated.restore(account, { refresh? }) // → { did, owner, session, client } | null
atproto.delegated.revoke(account)   // → void
atproto.delegated.metadata          // the client metadata document
```

Every method acts for the person signed in on the current request, and none accepts another owner. Signed out, `start` and `revoke` throw 401, `list` is empty, `has` is false and `restore` is `null`. Without `delegated` in the config every method throws.

- `start` takes a DID or handle and goes to whatever authorization server that account names. `state` is any JSON value of yours; it is kept on the server with the flow and handed back when it finishes.
- `restore` resolves `null` when the person holds no usable session for the account (never approved, removed, expired, revoked) and throws when that could not be determined (network or storage failure, busy lock). `refresh: true` forces a token refresh; `refresh: false` skips the refresh, so a grant that has ended shows at the first request instead. Restore per request and keep the result on the server.
- `revoke` removes the session here and then revokes the grant at the authorization server. A failed revocation is logged and does not fail the call. If the stored session could not be removed it throws 503.
- A new approval for an account the person already holds replaces the stored session, and the grant it replaced is revoked once the new one is stored.

### Deciding whether to keep a grant

`accept(grant)` runs after the code was exchanged and before anything is stored. Return `true` to keep the grant. `false` or `{ reject: value }` revokes the new grant, stores nothing, and leaves a session the person already holds for that account as it was; `finish()` then reports `rejected` with your value as `rejection`. If the hook throws, the grant is revoked and the error is rethrown.

```ts
accept: ({ owner, account, scope, requestedScope, state, tokenResponse, session, client }) => { /* ... */ }
```

`scope` is what was granted. `tokenResponse` is the authorization server's answer to the code exchange without the tokens, for fields a server adds of its own. `session` and `client` are the new session, held in memory, for a request your decision depends on. The library applies no policy of its own here: which scopes are enough, who approved, and what roles mean are yours to check.

### The callback route

Your route at `redirectPath` calls `finish()`, which reads the request's query, completes the flow and resolves with the outcome. It sets no cookie and never redirects; it throws only what `accept` threw. On success the result has `account`, `scope`, and the `returnTo` and `state` given to `start()`. `returnTo` was checked to be a local path when the flow started.

```ts
// src/routes/oauth/delegated/callback/+server.ts
export async function GET() {
  const result = await atproto.delegated.finish();
  if (result.ok) redirect(303, result.returnTo ?? `/accounts/${result.account}`);
  redirect(303, `/accounts?error=${result.reason}`);
}
```

Otherwise `result.reason` is one of:

| Reason | Meaning |
|---|---|
| `invalid_state` | Unknown, expired or already used state, or another browser than the one that started. Nothing was spent |
| `signed_out` / `owner_mismatch` | Nobody, or someone else than the person who started the flow, is signed in. The state is spent |
| `denied` | The person declined at the authorization server |
| `failed` | The authorization server refused; `code` has its OAuth error code if it sent a standard one |
| `unavailable` | No answer from the authorization server, or the session could not be stored. Try again |
| `account_mismatch` | Another account was authorized than the one asked for (`authorized`). That grant was revoked |
| `rejected` | `accept` did not keep the grant |

`owner`, `returnTo` and `state` are in the result only when the person who started the flow is the one finishing it.

### What is guaranteed

- **A delegated session never signs the browser in.** The delegated callback sets no session cookie. Its sign-in state is kept apart from the main client's and carries its own marker, so the main callback rejects it, and the delegated callback rejects a main one.
- **A delegated session is not restorable from a cookie.** It is stored under `delegated:<owner DID>/<account DID>`, never under a DID, so the `did` cookie, `api.restoreSession(did)` and `api.getGrantInfo(did)` cannot reach it, also when both kinds share a store. The account can still sign in to your app itself through the main client; that is a separate session.
- **A flow belongs to the person and browser that started it.** The state names the person and a per-flow cookie of that browser. Anyone else finishing it gets nothing, and no code is exchanged.
- **One person cannot use another's session.** Every lookup is for the signed-in person's own key, and a stored record names its owner and is ignored under any other.

Not guaranteed, on purpose: **a delegated session does not end when the person signs out.** It belongs to the person, not to a browser or a login. `api.logout()` leaves it stored and its grant live; nobody can use it while that person is signed out, and it is usable again after their next sign-in. To drop it, call `list()` and `revoke()` before `logout()`.

These hold for the library's API. Code that reads the session store directly is outside them.

### Storage

Delegated sessions follow the same rules as main sessions. On more than one worker they need strongly consistent storage and a shared lock: with `cloudflareD1Sessions` each delegated session is its own row in the same table (the `did` column then holds `delegated:<owner>/<account>`), with the same fenced refresh lock, and `pruneD1Sessions` removes idle ones. With other stores `requestLock` is used, named per client and owner; Cloudflare KV has the limits described under [Stores](#stores).

A session expires `sessionTtl` after it was stored or last refreshed. An expired one is never refreshed and reads as none. Set a matching TTL on a KV or Upstash store used only for delegated sessions so the records are also removed.

`list()` needs a store that can list keys by prefix. The stores shipped here can. For your own store add `keys(prefix: string): Promise<string[]>`; without it `list()` throws a `TypeError` and everything else works. A Cloudflare KV listing can lag behind a write by up to a minute; `has()` and `restore()` read the key itself.

### Development (loopback)

Delegated sessions also work with the loopback client used when `origin` is empty in dev: a loopback `client_id` is made of its redirect URI and scope, so the second callback path is a second client. It is a public client, so `metadata` is not shown, and its grants last two weeks at most on the reference PDS (sessions expire here after 14 days in that mode, whatever `sessionTtl` says). An authorization server may refuse loopback clients altogether; that is its own policy, and `start()` then throws its 400.

## Helpers (`/helper`)

Pure atproto utilities — no auth state, no `event.locals` magic. Pass `did` explicitly.

| Function | Notes |
|---|---|
| `parseUri(uri)` | AT URI → `{ repo, collection, rkey }` |
| `resolveHandle({ handle, doh?, slingshot? })` | handle → DID |
| `actorToDid(actor, opts?)` | handle or DID → DID |
| `loadMiniDoc(identifier, opts?)` | `{ did, handle, pds }` via slingshot, fallback PLC + describeRepo |
| `loadHandle(did, opts?)` | DID → handle (cached) |
| `loadHandles(dids, opts?)` | parallel batch |
| `getPDS(did, opts?)` | DID → PDS endpoint |
| `getPDSClient({ did }, opts?)` | unauthenticated atcute Client |
| `listRecords({ did, collection, ... })` | repo records |
| `getRecord({ did, collection, rkey?, ... })` | single record |
| `getRecordByUri(uri, opts?)` | record by AT URI (slingshot or fallback) |
| `describeRepo({ did, ... })` | repo metadata |
| `getBlobURL({ did, blob })` | direct PDS blob URL |
| `recentRecords(collection, opts?)` | recent records by collection from UFO firehose |
| `countBacklinks(target, source, opts?)` | constellation: like-count, follower-count, etc. |
| `countDistinctBacklinkers(target, source, opts?)` | constellation: distinct-DID count |
| `listBacklinks(target, source, opts?)` | constellation: paginated linking records |
| `listDistinctBacklinkers(target, source, opts?)` | constellation: paginated distinct DIDs |
| `backlinksRollup(target, opts?)` | constellation: all sources rolled up |
| `createTID()` | TID rkey |
| `readThroughCache(cache, key, load)` | the generic cache wrapper used internally |

### Microcosm services (slingshot / UFO / constellation)

By default, three [microcosm-rs](https://github.com/at-microcosm/microcosm-rs) services back the helpers ([tangled mirror](https://tangled.org/microcosm.blue/microcosm-rs)):

| Service | Default URL | Used by |
|---|---|---|
| Slingshot | `slingshot.microcosm.blue` | identity (handle ↔ DID ↔ PDS), `getRecordByUri` |
| UFO | `ufos-api.microcosm.blue` | `recentRecords` (firehose by collection) |
| Constellation | `constellation.microcosm.blue` | backlinks (likes, follows, replies, …) |

All three default URLs are swappable to a self-hosted instance per call:

```ts
loadHandle(did, { slingshot: 'https://my.host' });
recentRecords('xyz.statusphere.status', { ufo: 'https://my.host' });
countBacklinks(uri, source, { constellation: 'https://my.host' });
```

Slingshot also accepts `slingshot: false` — disables the call and falls straight through to the PLC + `describeRepo` fallback (useful when slingshot is degraded for a particular case, or for testing the fallback path). UFO and Constellation have no fallback (no other index gives the same data). Setting `constellation: false` explicitly disables the index and all five backlinks helpers return `undefined` without fetching in production mode; isolated mode throws instead. Setting `ufo: false` causes `recentRecords` to throw in either mode.

All microcosm calls go through a per-host **circuit breaker** (3 consecutive failures → 60s open, then half-open) and a **5s request timeout**, so an outage fails fast. In production mode, slingshot skips to the fallback and UFO/Constellation return empty/`undefined`; isolated mode propagates failures instead.

### Constellation: backlinks

Given a target (AT URI or DID) and a `{ collection, path }` source describing what links you're looking for, [Constellation](https://constellation.microcosm.blue/) answers "who linked to this":

```ts
import { countBacklinks, listDistinctBacklinkers } from '@svelte-atproto/oauth/helper';

// like-count for a post
const likes = await countBacklinks(postUri, {
  collection: 'app.bsky.feed.like',
  path: '.subject.uri'
});

// follower-count for a DID
const followers = await countBacklinks(did, {
  collection: 'app.bsky.graph.follow',
  path: '.subject'
});

// who reposted a post
const page = await listDistinctBacklinkers(postUri, {
  collection: 'app.bsky.feed.repost',
  path: '.subject.uri'
}, { limit: 50 });
const dids = page?.dids ?? [];
```

`backlinksRollup(target)` returns a `{ [collection]: { [path]: { records, distinct_dids } } }` rollup of every source pointing at `target` — handy for a "what does the network say about this" overview.

## Browser-only flow (`/browser`)

For static-site deployments (no server runtime — GitHub Pages, Cloudflare Pages without functions, S3, etc.). The browser SDK stores OAuth sessions, including tokens and DPoP key material, in `localStorage`; protect the origin against XSS. The only thing that needs to be served is a prerendered `oauth-client-metadata.json`.

```ts
// src/lib/atproto.ts
import { createAtprotoBrowserAuth } from '@svelte-atproto/oauth/browser';

export const atproto = createAtprotoBrowserAuth({
	origin: 'https://my-app.example',
	scope: 'atproto',
	signupPDS: 'https://pds.rip/' // optional
});
```

```ts
// src/routes/oauth-client-metadata.json/+server.ts
import { atproto } from '$lib/atproto';
import { json } from '@sveltejs/kit';
export const prerender = true;
export const GET = () => json(atproto.metadata);
```

```svelte
<!-- src/routes/+layout.svelte -->
<script>
	import { onMount } from 'svelte';
	import { atproto } from '$lib/atproto';
	onMount(() => atproto.init());
</script>
```

In components:

```svelte
<script>
	import { atproto } from '$lib/atproto';
	const { user, login, logout } = atproto;
</script>

{#if $user.isInitializing}
	loading…
{:else if $user.isLoggedIn}
	signed in as {$user.did}
	<button onclick={logout}>Sign out</button>
{:else}
	<button onclick={() => login('alice.bsky.social')}>Sign in</button>
{/if}
```

In dev, the lib uses a loopback `client_id` automatically — no public URL or metadata route needed for local testing.

`atproto.user` is a `svelte/store` `Readable` so components consume it via `$user.x` (auto-subscription).

### Multiple accounts

Signing in as another account keeps the earlier ones signed in. `atproto.user` stays the active account; `atproto.accounts` lists every account with a retained session.

```svelte
<script>
	import { atproto } from '$lib/atproto';
	const { user, accounts, switchAccount, login, logout, logoutAll } = atproto;
</script>

{#each $accounts as account (account.did)}
	<button disabled={account.active} onclick={() => switchAccount(account.did)}>{account.did}</button>
	<button onclick={() => logout({ did: account.did })}>Sign out</button>
{/each}
<button onclick={() => login('bob.example.com')}>Add account</button>
<button onclick={logoutAll}>Sign out of all accounts</button>
```

- `switchAccount(did)` restores the retained session; it does not revoke anything or repeat authorization. On failure it throws `AccountSwitchError` and the previous account stays active: `reason` is `'reauthorization_required'` (the session is gone; call `login(did)`) or `'unavailable'` (network/storage failure; the session is kept, retry later).
- `logout()` signs out the account selected in shared storage and leaves no account active; it never selects another one. A tab that has not caught up with a change made elsewhere follows that selection, so it cannot sign out the account it still shows by accident; pass a DID to sign out a specific account. Call `switchAccount` afterwards if your app should fall back to a remaining account. `logout({ did })` signs out one account, active or not. `logoutAll()` covers every account in this browser, not other devices.
- The active account is shared by all tabs of the origin. Other tabs follow a switch, sign-out, reauthorization or permission upgrade through `storage` events and re-check when they become visible; `user` (including `permissions` and `client`) and `accounts` update there too. With an isolated network profile, `assertBrowserEgress` runs before any of this restores a session. Frozen tabs catch up late, so treat this as eventual.
- `accounts` holds DIDs only and reading it never refreshes a token. Keep handles and avatars in your app, keyed by DID. An entry means a session is stored, not that it still works.
- A `client` belongs to the account it was created for and does not start sending as the new account after a switch. Read `$user.client` when you make a request, key private caches and drafts by DID, and drop late responses for a previous account.
- Permissions, request history and pending upgrades remain per account. An upgrade callback that returns after another account was selected is rejected with `identity_mismatch` and changes neither account.

The browser SDK stores a callback's session before returning it. If a login for a specific DID comes back as a different, already retained account, that account's stored session has been replaced before the mismatch can be checked; it is signed out (`identity_mismatch`) and must sign in again. Other accounts are unaffected.

Multi-account support is browser-only for now; server OAuth still has one account per browser session.

## Bsky helpers (`/bsky`)

Opt-in. Anyone on a custom appview never imports this and pays nothing.

```ts
import { loadBskyProfile, loadBskyProfiles, getCDNImageBlobUrl } from '@svelte-atproto/oauth/bsky';

const profile = await loadBskyProfile(did, { cache });
const profiles = await loadBskyProfiles(dids, { cache });  // batched via app.bsky.actor.getProfiles (25/call)
const imgUrl = getCDNImageBlobUrl({ did, blob });
```

## Stores

```ts
import { memory } from '@svelte-atproto/oauth/server/stores/memory';
import { cloudflareKV } from '@svelte-atproto/oauth/server/stores/cloudflare';
import { upstashRedis } from '@svelte-atproto/oauth/server/stores/upstash';
```

Or implement your own — anything matching atcute's `Store<K, V>` interface works. Session adapters must preserve the extra `svelteAtproto` request-history, `svelteAtprotoGrant` times, `svelteAtprotoSessionId` login-generation and `svelteAtprotoDelegated` owner fields, and must not assume a session key is a DID (delegated sessions use `delegated:<owner>/<account>`). The shipped stores also have `keys(prefix)`, which `delegated.list()` needs and nothing else does; `/server` exports `SessionWithHistory` and `AuthorizationHistory` types.

For multiple workers, sessions need strongly consistent storage and a lock that all workers share. On Cloudflare use `cloudflareD1Sessions` (next section). Elsewhere, configure `requestLock(name, operation)` with a distributed lock and use a strongly consistent store. Cloudflare KV is eventually consistent: a lock around it does not help, because the next worker can still read the old tokens. State storage must support timely, single-use callback consumption; KV is fine for that.

### Cloudflare: sessions in D1

`cloudflareD1Sessions` keeps sessions in a D1 table, one row per account, together with the lock that guards token refresh. Every query runs on the database's primary, so reads are strongly consistent; only one worker refreshes at a time, and a worker that lost the lock cannot write. Use it when more than one isolate can touch the same account's session, in particular when your server acts for an account from someone else's request (`restoreSession` below).

Why KV is not enough: refresh tokens are single-use, and the reference PDS deletes the whole grant when a used one is presented again. With KV, a worker in another location can read the previous tokens for a minute or more after a refresh, and the per-process lock does not see other isolates. Either way the old refresh token gets sent twice and the person is signed out.

**Use a D1 database that holds nothing else.** The rows contain refresh tokens and DPoP private keys. In a database shared with app data, restoring that database with Time Travel to undo an app mistake would also put back refresh tokens that have been used since, and every affected person would lose their grant at the next refresh; and every export or dump of the database would contain everyone's tokens. A database of its own is restored and exported only on purpose.

```sh
wrangler d1 create my-app-oauth
```

```jsonc
// wrangler.jsonc
{
  "d1_databases": [
    { "binding": "OAUTH_DB", "database_name": "my-app-oauth", "database_id": "<id>", "migrations_dir": "migrations/oauth" }
  ]
}
```

```sql
-- migrations/oauth/0001_oauth_sessions.sql: the output of d1SessionSchema()
CREATE TABLE IF NOT EXISTS oauth_sessions (
	did TEXT PRIMARY KEY,
	session_json TEXT,
	lease_id TEXT,
	lease_expires_at INTEGER,
	committed_leases TEXT NOT NULL DEFAULT '[]',
	issued_at INTEGER,
	refreshed_at INTEGER,
	access_token_expires_at INTEGER,
	confidential INTEGER,
	issuer TEXT,
	written_at INTEGER
) WITHOUT ROWID;
```

```sh
wrangler d1 migrations apply my-app-oauth --remote
```

```ts
// src/lib/atproto/index.ts
import { cloudflareKV, cloudflareD1Sessions } from '@svelte-atproto/oauth/server/stores/cloudflare';

export const atproto = createAtprotoAuth({
  // ...
  sessions: cloudflareD1Sessions('OAUTH_DB'),
  states: cloudflareKV('OAUTH_STATES', { ttl: 600 }) // callback state stays in KV
});
```

Nothing else is needed: no extra build step and no change to the Worker entry. Delete sessions nobody used for 400 days from a scheduled handler, for example once a day:

```ts
import { pruneD1Sessions } from '@svelte-atproto/oauth/server/stores/cloudflare';

export default {
  async scheduled(_controller, env) {
    await pruneD1Sessions(env.OAUTH_DB); // resolves to the number of rows deleted
  }
};
```

Options: `table` (default `oauth_sessions`; pass the same name to `d1SessionSchema(table)` and `pruneD1Sessions(db, { table })` when one database serves several OAuth clients or networks), `leaseMs` (how long a refresh may hold the lock, default 30 s), `waitMs` (how long a request waits for the lock, default 10 s, at most 20 s: the OAuth SDK allows a session lookup 30 s in all, counted from before the wait). Pass the `D1Database` binding instead of a name if you prefer; outside a SvelteKit request (a `scheduled` handler) a name is resolved from `cloudflare:workers`, which exists on SvelteKit 3 / adapter-cloudflare 8, so pass the binding there on SvelteKit 2. Do not set `requestLock`; it is not used for sessions with this store.

**Behaviour to know about**

- Pass the binding itself, never `env.OAUTH_DB.withSession()`. A session object may read from a replica that is behind; `cloudflareD1Sessions` refuses one with a `TypeError`. Enabling read replication on the database is harmless but brings nothing: this store always asks the primary.
- A D1 database has one primary, in one region. Every signed-in request makes one query to it (three when it also calls `getPermissions`/`can`), so a person far from that region pays a round trip across the world on each request, on the order of 100 to 200 ms; nobody has measured this for this library yet. Create the database with a location hint near most of your users.
- A request that cannot get the lock within `waitMs` is treated like any temporary failure: the cookie is kept and that one request is served signed out. `restoreSession` throws `SessionLockError` in that case. Waiting means asking the database again after a growing pause; a refresh normally takes well under a second.
- If a worker dies between receiving a refreshed token and storing it, that token is lost and the grant ends at the next refresh; the person signs in again. The same happens when the database stays unreachable through every attempt to store it and the write did not go in; if it did go in, the grant lives on. No lock can undo a refresh the authorization server has already performed. A stale token is never written.
- A missing binding outside development rejects with `CloudflareD1BindingError`, and a missing table or column with `D1SessionSchemaError`; nothing falls back to memory. In `vite dev` and `vite preview` the binding is the real local D1 of Wrangler's platform proxy, sessions survive a restart, and the table is created on first use. Only when the binding is missing in dev are sessions kept in memory, with a warning.
- The columns besides `session_json` are there for your own bulk questions, in milliseconds since the epoch: `issued_at`, `refreshed_at`, `access_token_expires_at`, `confidential` (1 or 0), `issuer`, `written_at`. For example, which accounts hold a grant that should outlast a date: `SELECT did FROM oauth_sessions WHERE session_json IS NOT NULL AND confidential = 1 AND issued_at + 63115200000 > ?` (see "How long will a grant last?" for what that number assumes). Add your own index if you query often; each index costs one more row written per refresh. Never select `session_json` in a shell or a log. Do not write to the table yourself.
- `DELETE FROM oauth_sessions` signs everyone out here; it does not revoke the grants at the authorization servers.
- Cost: one row read per signed-in request and two rows written per hourly refresh, with no per-request charge. On the free plan the first limit reached is 100,000 rows written per day, around 25,000 accounts that are each active two hours a day.

**Switching an existing app from KV**

1. Create the database, add the binding, apply the migration, and change `sessions` as above. Keep `states` on KV.
2. Add `pruneD1Sessions` to a scheduled handler.
3. Remove a custom `requestLock`, and replace any second OAuth client or direct KV read of sessions with `atproto.api.restoreSession(did)` / `getGrantInfo(did)`.
4. Deploy. **Everyone is signed out once** and signs in again: the new table starts empty, and tokens are not copied over. The old grants stay in KV and at the authorization server until they expire; you can delete the old session keys once nothing else uses that namespace.

The `@svelte-atproto/sv` add-on does not set this up yet; follow the steps above after scaffolding with `storage:cloudflare`.

### Optional: share public issuer metadata across Workers

By default, each auth instance caches OAuth discovery in memory. To avoid fetching the same public authorization server metadata again on a cold session restore, add this standalone migration to the **app database**, not the dedicated OAuth session database. Apply it locally too; this table is not created on demand.

```sql
-- Output of d1IssuerMetadataSchema()
CREATE TABLE IF NOT EXISTS oauth_issuer_metadata (
	cache_key TEXT PRIMARY KEY NOT NULL,
	metadata TEXT NOT NULL,
	fetched_at INTEGER NOT NULL
);
```

```ts
import { cloudflareD1IssuerMetadata } from '@svelte-atproto/oauth/server/stores/cloudflare';

export const atproto = createAtprotoAuth({
  // ...existing session, state and client configuration
  issuerMetadataCache: cloudflareD1IssuerMetadata('DB', { namespace: 'my-app' })
});
```

Use a distinct namespace per app and transport environment. Keys also include the app origin, network mode and network namespace, and exact issuer. A delegated client on a different network remains memory-only. **Only trusted server code may write this table**: metadata determines where OAuth requests are sent. The SDK schema and issuer are checked again on read; validation cannot authenticate the writer.

A warm hit needs no D1 query. A cold hit costs one read. Missing, malformed, expired or unavailable cache entries fall back to SDK discovery. A network fetch can update the table and evict old rows in one batch (500 rows total, 2 KiB keys, 8 KiB metadata). Entries are usable for less than two minutes from lookup, not from the last read; expired rows can remain until replaced or evicted. As with the memory cache, an endpoint change can take that long to propagate. The SDK still verifies the issuer over the network during refresh and honors forced discovery. Session checks and locks are unchanged. No token, nonce, identity result, protected-resource metadata or HTTP response is shared by this cache.

### Acting for an account from another request

```ts
const host = await atproto.api.restoreSession(hostDid); // { did, session, client } | null
if (host) await host.client.post('com.atproto.repo.createRecord', { input });
```

`restoreSession(did, { refresh? })` restores the stored session of any account, whoever is making the request: a cron job, a bot, a guest redeeming an invite link. It is not tied to a cookie and performs **no authorization**: decide first whether this request may act as that account, keep the result on the server, and treat the DID as a secret-bearing capability in your own code. It resolves `null` when there is no usable grant (never signed in, signed out, revoked, expired) and throws when that could not be determined (network or storage failure, busy lock); retry those. It is safe next to that account's own requests to the extent the session store is; on Cloudflare that means `cloudflareD1Sessions`.

Never call it with a DID taken from a guest's request without your own check (a valid invite, a job you scheduled), and never return the session, the client or tokens to a browser. Restore per request rather than keeping the result: a session object belongs to the grant it was restored from, and after that account signs in again or upgrades its permissions the old object's requests fail instead of touching the new grant.

### How long will a grant last?

```ts
const grant = await atproto.api.getGrantInfo(hostDid);
if (grant?.estimate.usableUntilIfRefreshed && grant.estimate.usableUntilIfRefreshed > event.endsAt) {
  // probably still usable at the end of the event
}
```

`getGrantInfo(did)` reads storage only (no refresh, no network) and returns `null` when nothing is stored. Like `restoreSession` it performs **no authorization** and works for any account: it tells whoever sees its result that the account signed in here, with which scopes and when, so do not expose it to guests either. The result is a plain object with `Date` values. What it reports falls in three groups:

| | Fields | Source |
|---|---|---|
| Known | `issuedAt`, `refreshedAt` | Recorded by your server when it received and last refreshed the tokens. `null` for sessions stored before this version: a refresh then records `refreshedAt`, but `issuedAt` and the estimates built on it stay `null` until the next sign-in. |
| Known | `accessTokenExpiresAt`, `scope`, `issuer`, `confidential`, `refreshable` | From the last token response and the stored session. The access token's expiry (about an hour) is not the grant's lifetime. |
| Assumed | `assumed.session`, `assumed.refresh` | Authorization servers do not publish these. The defaults are the reference PDS's constants: a grant ends 2 years after it was issued and a refresh token expires after 3 months without use for confidential clients; 2 weeks for both for public clients, which includes the loopback client used in development. |
| Estimated | `estimate.sessionEndsAt`, `refreshableUntil`, `usableUntil`, `usableUntilIfRefreshed` | Known times plus assumed limits. `usableUntil` assumes nothing refreshes the grant from now on; `usableUntilIfRefreshed` assumes it is used at least once per refresh limit. |

Treat the estimates as "probably", never as a guarantee: the person can revoke access at any moment, a server may apply other limits or change them, and a refresh can fail. Handle `restoreSession` returning `null` wherever you rely on a grant. A permission upgrade is a new grant and restarts `issuedAt`. If you know the limits of a particular server, supply them: `grantLifetimes: ({ issuer, confidential }) => ({ session, refresh })` in milliseconds.

### KV binding lookup

`cloudflareKV` accepts either a binding name or a `KVNamespace` directly. Name-based lookups (`cloudflareKV('OAUTH_SESSIONS')`) resolve `event.platform.env` on SvelteKit 2 and `cloudflare:workers` `env` on SvelteKit 3 / `@sveltejs/adapter-cloudflare` 8 (including Vite's local platform proxy in dev/preview). In dev, a missing binding falls back to in-memory storage; outside dev, missing bindings log an error and reject with `CloudflareKVBindingError` instead of silently falling back to memory. When passing a binding directly from `cloudflare:workers`, wrap it in a function (`() => cloudflareKV(env.OAUTH_SESSIONS)`) because Worker bindings are unavailable during build/prerender.

## CLI

```sh
atproto-oauth setup    # idempotent — generates COOKIE_SECRET + CLIENT_ASSERTION_KEY into .env
atproto-oauth secret   # print a fresh COOKIE_SECRET to stdout
atproto-oauth keygen   # print a fresh CLIENT_ASSERTION_KEY (JWK) to stdout
```

For production secrets, pipe into your secrets manager:

```sh
atproto-oauth secret | wrangler secret put COOKIE_SECRET
atproto-oauth keygen | wrangler secret put CLIENT_ASSERTION_KEY
```

## Moderation

Report and moderator-inbox helpers live in `@atmo-dev/contrail/moderation`.
Pass them the atcute `Client` from a server or browser session created here.

## Development

Use Node 24 LTS and pnpm. `pnpm test` runs type checks, builds, and regression tests, including one suite in real workerd (through Miniflare, two isolates on one local D1 database) and a second pass of the server suites against the D1 session store. CI runs the suite with both SvelteKit 2 and 3; the add-on's integration suite also checks, builds, and serves generated applications on both majors. For manual server/browser testing, see the [progressive-permissions example](examples/progressive-permissions/README.md).

## Status

Pre-1.0. The public API is small and unlikely to churn, but expect breaking changes until stabilized. Issues + PRs welcome at <https://github.com/flo-bit/svelte-atproto-oauth>.

## License

MIT
