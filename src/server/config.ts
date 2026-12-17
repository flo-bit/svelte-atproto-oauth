import {
	MemoryStore,
	type Store,
	type StoredSession,
	type StoredState
} from '@atcute/oauth-node-client';
import type { Did } from '@atcute/lexicons';
import { building, dev } from '$app/env';
import { normalizeScope, validateScope } from '../permissions/index.js';
import { localRequestLock, type RequestLock } from './lock.js';
import { scopeReplay, type ScopeReplay } from './scope-replay.js';
import type { GrantLifetimesOption } from './grant.js';
import {
	createActorResolver,
	networkFetch,
	type AtprotoNetwork,
	type IdentityOptions
} from '../network/index.js';
import { memory } from './stores/memory.js';
import type { DelegatedGrant, DelegatedDecision } from './delegated.js';
import { discoveryCaches, type Discovery, type IssuerMetadataCache } from './discovery.js';

export type SessionsStore = Store<Did, StoredSession>;
export type StatesStore = Store<string, StoredState>;

// Loose accepted shape at the user boundary. Adapter factories like
// `memory()` / `cloudflareKV()` return `Store<string, unknown>` when no
// type parameters are specified; we accept any compatible store and cast
// internally when handing off to atcute's strict `OAuthClientStores`.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type AnyStore = Store<string, any>;

/**
 * What a store needs besides `Store` so that delegated sessions can be listed: every key that
 * starts with `prefix`. The stores shipped with this package have it. Not part of `AnyStore`:
 * a store is never required to have it, and one whose `keys` is something else is still accepted
 * (`delegated.list()` then fails when it is called).
 */
export interface KeyListing {
	keys(prefix: string): Promise<string[]>;
}

/**
 * A store value, a factory returning a store, or a factory returning
 * undefined to fall back to the library's in-memory default in dev. Outside
 * dev, a factory returning undefined/null throws rather than silently falling
 * back to memory.
 */
type StoreOrFactory<S> = S | (() => S | undefined | null);

/**
 * A second OAuth client beside the main one, for sessions on accounts a signed-in person was
 * approved for (a group, a shared account). It has its own client_id, client metadata and
 * callback, and shares the main client's key and JWKS, origin, request lock and, unless
 * `network` is set, network settings. See `atproto.delegated`.
 */
export interface DelegatedConfig {
	/** Every scope this client may request. Must include `atproto`. `start({ scope })` narrows it. */
	scope: string | readonly string[];

	/** Path of this client's metadata, which is its client_id. Default `/oauth/delegated/client-metadata.json`. */
	metadataPath?: string;

	/**
	 * Path the authorization server returns to. Default `/oauth/delegated/callback`. The library
	 * does not serve it: your own route there calls `atproto.delegated.finish()`.
	 */
	redirectPath?: string;

	/** Shown by the authorization server when it asks for approval. Absolute URLs. */
	metadata?: {
		client_name?: string;
		client_uri?: string;
		logo_uri?: string;
		policy_uri?: string;
		tos_uri?: string;
	};

	/**
	 * Where delegated sessions are kept, under keys `delegated:<owner DID>/<account DID>`.
	 * Default: the main `sessions` store. Pass a store with a TTL (`cloudflareKV(name, { ttl })`)
	 * or a D1 table of its own to keep them apart or to have them removed when they expire.
	 */
	sessions?: StoreOrFactory<AnyStore>;

	/**
	 * Seconds a delegated session stays usable after it was stored or last refreshed. Default 90
	 * days, the time the reference PDS keeps an unused refresh token of a confidential client.
	 */
	sessionTtl?: number;

	/** Network profile for this client's requests, instead of the main client's settings. */
	network?: AtprotoNetwork;

	/**
	 * Decides whether a new grant is kept. Runs after the code was exchanged and before anything
	 * is stored. Return `true` to keep it. On `false` or `{ reject }` the grant is revoked,
	 * nothing is stored, and a session the owner already holds for that account stays as it is.
	 * If it throws, the grant is revoked and the error is rethrown.
	 */
	accept?: (grant: DelegatedGrant) => DelegatedDecision | Promise<DelegatedDecision>;
}

export interface ResolvedDelegated {
	metadataPath: string;
	redirectPath: string;
	scope: string[];
	metadata: Record<string, string>;
	sessionTtlMs: number;
	identity: IdentityOptions;
	fetch: typeof globalThis.fetch | undefined;
	accept: DelegatedConfig['accept'];
	resolveSessions: () => AnyStore;
	/** The main client's caches on the same network; its own on a network of its own. */
	discovery: Discovery;
}

export interface AtprotoAuthConfig extends IdentityOptions {
	/**
	 * Public origin of the deployed app (e.g. `https://mybookmarks.app`).
	 * Leave undefined in dev → falls back to loopback (`http://127.0.0.1:<devPort>`).
	 * Required outside dev.
	 */
	origin?: string | undefined;

	/**
	 * HMAC secret for signed cookies. Required outside dev. In dev, falls
	 * back to a fixed dev string with a one-time warning.
	 */
	cookieSecret?: string | undefined;

	/**
	 * JSON-stringified `ClientAssertionPrivateJwk` for confidential client
	 * signing. Required when `origin` is set; ignored in dev loopback.
	 */
	clientAssertionKey?: string | undefined;

	/**
	 * Declared scopes and default login request. Override per flow with startLogin({ scope }).
	 * Default `'atproto'` (login only — identity, no write
	 * access). Add space-separated scope tokens for more permissions:
	 * - `'atproto repo:app.bsky.feed.post'` — write to a collection
	 * - `'atproto blob?accept=image/*'` — upload images
	 * - `'atproto rpc?lxm=<nsid>&aud=<did>'` — proxied RPC
	 *
	 * String or array of strings. Use atcute's `scope` helpers for type-safe
	 * construction (`scope.repo({...})`, `scope.blob({...})`, …).
	 */
	scope?: string | readonly string[];

	/** Standalone RPC tokens to replay only while granted and declared. Include retired audiences. */
	replayGrantedRpc?: readonly string[];

	/**
	 * Optional exact permission tokens (for example one Space grant). Left out of the default login
	 * request and replayed only while the current grant holds that exact permission. Include retired ones.
	 */
	replayGrantedScopes?: readonly string[];

	/**
	 * PDS URL used for new-account signup. Leave undefined to disable
	 * signup. The user picks dev vs prod themselves
	 * (e.g. `dev ? 'https://pds.rip/' : 'https://selfhosted.social/'`).
	 */
	signupPDS?: string | undefined;

	/** Default `/oauth/callback`. */
	redirectPath?: string;

	/** Path served for OAuth client metadata. Default `/oauth-client-metadata.json`. */
	metadataPath?: string;

	/** Path served for OAuth JWKS. Default `/oauth/jwks.json`. */
	jwksPath?: string;

	/** Path that POSTs to start a login flow (returns `{ url }`). Default `/oauth/login`. */
	loginPath?: string;

	/** Path that POSTs to request incremental permissions. Default `/oauth/permissions`. */
	permissionsPath?: string;

	/** Path that POSTs to log the user out. Default `/oauth/logout`. */
	logoutPath?: string;

	/** DoH resolver URL for handle resolution. Default Mozilla/Cloudflare. */
	doh?: string;

	/** Loopback port used in dev. Default 5173 (Vite's default). Override if your dev server runs elsewhere. */
	devPort?: number;

	/** Cookie max-age in seconds. Default 180 days. */
	cookieMaxAge?: number;

	/**
	 * Session store. Optional — defaults to in-memory. Wire a persistent
	 * adapter (cloudflareKV, upstashRedis, …) for production.
	 */
	sessions?: StoreOrFactory<AnyStore>;

	/**
	 * State store (10 min TTL). Optional — defaults to in-memory.
	 */
	states?: StoreOrFactory<AnyStore>;

	/** Optional shared cache of public OAuth authorization server metadata. Default: memory only. */
	issuerMetadataCache?: IssuerMetadataCache;

	/** Coordinates refreshes, authorization commits, and logout. Default is process-local.
	 * Multi-instance deployments need a distributed lock AND a strongly consistent session store.
	 * A session store with its own lock (`cloudflareD1Sessions`) does not use this for sessions.
	 */
	requestLock?: RequestLock;

	/**
	 * Limits assumed by `api.getGrantInfo()` for an authorization server, in milliseconds.
	 * Servers do not publish them; the default is what the reference PDS applies.
	 */
	grantLifetimes?: GrantLifetimesOption;

	/** A second client for sessions on other accounts a signed-in person was approved for. */
	delegated?: DelegatedConfig;
}

export interface ResolvedConfig {
	origin: string | undefined;
	cookieSecret: string;
	clientAssertionKey: string | undefined;
	signupPDS: string | undefined;
	redirectPath: string;
	metadataPath: string;
	jwksPath: string;
	loginPath: string;
	logoutPath: string;
	permissionsPath: string;
	doh: string;
	identity: IdentityOptions;
	fetch: typeof globalThis.fetch | undefined;
	dev: boolean;
	devPort: number;
	cookieMaxAge: number;
	scope: string[];
	scopeString: string;
	scopeReplay: ScopeReplay;
	resolveSessions: () => AnyStore;
	resolveStates: () => AnyStore;
	requestLock: RequestLock;
	grantLifetimes: GrantLifetimesOption | undefined;
	delegated: ResolvedDelegated | undefined;
	/** Server metadata and DPoP nonces, shared by every client of this auth instance. */
	discovery: Discovery;
}

const DEFAULT_DOH = 'https://mozilla.cloudflare-dns.com/dns-query';
const DEFAULT_REDIRECT = '/oauth/callback';
const DEFAULT_METADATA_PATH = '/oauth-client-metadata.json';
const DEFAULT_JWKS_PATH = '/oauth/jwks.json';
const DEFAULT_LOGIN_PATH = '/oauth/login';
const DEFAULT_LOGOUT_PATH = '/oauth/logout';
const DEFAULT_DEV_PORT = 5173;
const DEFAULT_MAX_AGE = 60 * 60 * 24 * 180;
const DEV_COOKIE_SECRET = 'dev-cookie-secret-not-for-production';
const DEFAULT_STATE_TTL_MS = 10 * 60 * 1000;
const DEFAULT_SCOPE = 'atproto';
const DEFAULT_DELEGATED_METADATA_PATH = '/oauth/delegated/client-metadata.json';
const DEFAULT_DELEGATED_REDIRECT = '/oauth/delegated/callback';
const DEFAULT_DELEGATED_TTL = 60 * 60 * 24 * 90;

function asFactory<S extends AnyStore>(
	s: StoreOrFactory<S>,
	fallback: S,
	label: 'sessions' | 'states'
): () => S {
	if (typeof s === 'function') {
		const fn = s as () => S | undefined | null;
		return () => {
			const store = fn();
			if (store) return store;
			if (dev || building) return fallback;
			const message = `atproto-oauth: ${label} store factory returned undefined outside dev`;
			console.error(`[atproto-oauth] ${message}`);
			throw new Error(message);
		};
	}
	return () => s;
}

let warnedDevSecret = false;

export function resolveConfig(c: AtprotoAuthConfig): ResolvedConfig {
	const identity: IdentityOptions = {
		network: c.network, plc: c.plc, doh: c.doh, actorResolver: c.actorResolver,
		handleResolver: c.handleResolver, didDocumentResolver: c.didDocumentResolver, fetch: c.fetch
	};
	createActorResolver(identity); // Validate explicit network configuration before starting OAuth.
	const fetchThis = c.network || c.fetch ? networkFetch(identity) : undefined;
	let cookieSecret = c.cookieSecret;
	if (!cookieSecret) {
		if (!dev) throw new Error('atproto-oauth: cookieSecret is required outside dev');
		if (!warnedDevSecret) {
			console.warn(
				'[atproto-oauth] cookieSecret not set — using a known dev fallback. ' +
					'Set `cookieSecret` (e.g. via env) before deploying.'
			);
			warnedDevSecret = true;
		}
		cookieSecret = DEV_COOKIE_SECRET;
	}

	const memSessions = memory<string, unknown>();
	const memStates = new MemoryStore<string, unknown>({ ttl: DEFAULT_STATE_TTL_MS });

	const sessions = c.sessions ?? memSessions;
	const states = c.states ?? memStates;

	const scope = normalizeScope(c.scope ?? DEFAULT_SCOPE);
	validateScope(scope, scope);

	const paths = {
		redirectPath: c.redirectPath ?? DEFAULT_REDIRECT,
		metadataPath: c.metadataPath ?? DEFAULT_METADATA_PATH,
		jwksPath: c.jwksPath ?? DEFAULT_JWKS_PATH,
		loginPath: c.loginPath ?? DEFAULT_LOGIN_PATH,
		logoutPath: c.logoutPath ?? DEFAULT_LOGOUT_PATH,
		permissionsPath: c.permissionsPath ?? '/oauth/permissions'
	};
	const resolveSessions = asFactory(sessions, memSessions, 'sessions');
	const discovery = discoveryCaches(c.issuerMetadataCache, c.network, c.origin);

	let delegated: ResolvedDelegated | undefined;
	if (c.delegated) {
		const d = c.delegated;
		const delegatedScope = normalizeScope(d.scope);
		validateScope(delegatedScope, delegatedScope);
		const metadataPath = d.metadataPath ?? DEFAULT_DELEGATED_METADATA_PATH;
		const redirectPath = d.redirectPath ?? DEFAULT_DELEGATED_REDIRECT;
		// The same path would make it the same client, or let one callback receive the other's.
		if (metadataPath === redirectPath || [metadataPath, redirectPath].some((path) =>
			!path.startsWith('/') || Object.values(paths).includes(path)))
			throw new TypeError('atproto-oauth: delegated paths must differ from every other OAuth path');
		const ttl = d.sessionTtl ?? DEFAULT_DELEGATED_TTL;
		if (!Number.isFinite(ttl) || ttl <= 0)
			throw new TypeError('atproto-oauth: delegated.sessionTtl must be a positive number of seconds');
		const own: IdentityOptions | undefined = d.network ? { network: d.network } : undefined;
		if (own) createActorResolver(own);
		delegated = {
			metadataPath,
			redirectPath,
			scope: delegatedScope,
			metadata: Object.fromEntries(
				Object.entries(d.metadata ?? {}).filter(
					(entry): entry is [string, string] => typeof entry[1] === 'string' && !!entry[1]
				)
			),
			sessionTtlMs: ttl * 1000,
			identity: own ?? identity,
			fetch: own ? networkFetch(own) : fetchThis,
			accept: d.accept,
			resolveSessions: d.sessions
				? asFactory(d.sessions, memSessions, 'sessions')
				: resolveSessions,
			// Another network is other servers; its metadata and nonces are never mixed in.
			discovery: d.network && d.network !== c.network ? discoveryCaches() : discovery
		};
	}

	return {
		origin: c.origin || undefined,
		cookieSecret,
		clientAssertionKey: c.clientAssertionKey || undefined,
		signupPDS: c.signupPDS || undefined,
		...paths,
		doh: c.doh ?? DEFAULT_DOH,
		identity,
		fetch: fetchThis,
		dev,
		devPort: c.devPort ?? DEFAULT_DEV_PORT,
		cookieMaxAge: c.cookieMaxAge ?? DEFAULT_MAX_AGE,
		scope,
		scopeString: scope.join(' '),
		scopeReplay: scopeReplay(c.replayGrantedRpc, c.replayGrantedScopes, scope),
		resolveSessions,
		resolveStates: asFactory(states, memStates, 'states'),
		requestLock: c.requestLock ?? localRequestLock,
		grantLifetimes: c.grantLifetimes,
		delegated,
		discovery
	};
}
