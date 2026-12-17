import {
	OAuthClient,
	type ClientAssertionPrivateJwk,
	type OAuthClientStores,
	type Store,
	type StoredSession
} from '@atcute/oauth-node-client';
import type { Did } from '@atcute/lexicons';
import { createActorResolver } from '../network/index.js';
import type { ResolvedConfig } from './config.js';
import { authorizationSessions, type AuthorizationState } from './authorization.js';
import { clientRequestLock, type RequestLock } from './lock.js';
import { boundStore, pinnedStore, type SessionCookie } from './session-cookie.js';
import { sessionCoordinator } from './session-lock.js';
import { coordinate } from './coordinated.js';

export interface ClientOptions {
	/** Bind every read, refresh and delete to this login generation. */
	identity?: SessionCookie;
	/** Use this store as is, for work that already holds the session lock. */
	store?: Store<Did, StoredSession>;
	/** For restored sessions: keep the client on the grant it first reads (see `pinnedStore`). */
	pinned?: boolean;
}

function sessionDid(name: string): Did | undefined {
	const match = /^oauth-session-(did:.+)$/.exec(name);
	return match ? (match[1] as Did) : undefined;
}

/** One OAuth client of this app: the main one, or the delegated one beside it. */
interface ClientProfile {
	metadataPath: string;
	redirectPath: string;
	scope: string[];
	/** Display fields for the client metadata (confidential clients only). */
	metadata?: Record<string, string>;
	identity: ResolvedConfig['identity'];
}

interface Wiring {
	sessions: Store<Did, StoredSession>;
	requestLock: RequestLock;
	fetch: typeof globalThis.fetch | undefined;
}

/**
 * Connects a raw session store to the SDK. A store with its own lock gets it wired in (the
 * client's `requestLock` is then not involved for sessions); any other store is decorated and
 * relies on `requestLock`.
 */
export function wireSessions(
	raw: Store<Did, StoredSession>,
	decorate: (store: Store<Did, StoredSession>, lock?: RequestLock) => Store<Did, StoredSession>,
	requestLock: RequestLock,
	base: typeof globalThis.fetch | undefined
): Wiring {
	const coordinator = sessionCoordinator(raw);
	if (!coordinator) return { sessions: decorate(raw, requestLock), requestLock, fetch: base };
	const access = coordinate(coordinator, raw, (input, init) =>
		base ? base(input, init) : globalThis.fetch(input, init)
	);
	return {
		sessions: access.guard(decorate(access.store)),
		requestLock: (name, operation) => {
			const did = sessionDid(name);
			return did ? access.lock(did, operation) : requestLock(name, operation);
		},
		fetch: access.fetch
	};
}

export function buildOAuthClient(
	config: ResolvedConfig,
	profile: ClientProfile,
	wiring: Wiring,
	/** The state store, and optionally caches shared between the clients of one auth instance. */
	shared: Omit<OAuthClientStores, 'sessions'>
): OAuthClient {
	const stores = { ...shared, sessions: wiring.sessions } as OAuthClientStores;
	const { fetch, requestLock } = wiring;

	if (config.dev && !config.origin) {
		// Dev loopback (no public URL, no key). The library builds a
		// `client_id` from redirect_uris + scope. 127.0.0.1 is mandatory.
		return new OAuthClient({
			metadata: {
				redirect_uris: [`http://127.0.0.1:${config.devPort}${profile.redirectPath}`],
				scope: profile.scope
			},
			actorResolver: createActorResolver(profile.identity),
			fetch,
			requestLock,
			stores
		});
	}

	if (!config.origin) {
		throw new Error('atproto-oauth: origin is required outside dev mode');
	}
	if (!config.clientAssertionKey) {
		throw new Error('atproto-oauth: clientAssertionKey is required when origin is set');
	}

	let key: ClientAssertionPrivateJwk;
	try {
		key = JSON.parse(config.clientAssertionKey) as ClientAssertionPrivateJwk;
	} catch {
		throw new Error('atproto-oauth: clientAssertionKey must be JSON-encoded JWK');
	}

	return new OAuthClient({
		metadata: {
			...profile.metadata,
			client_id: `${config.origin}${profile.metadataPath}`,
			redirect_uris: [`${config.origin}${profile.redirectPath}`],
			scope: profile.scope,
			// One key and one JWKS document for every client of this app.
			jwks_uri: `${config.origin}${config.jwksPath}`
		},
		keyset: [key],
		actorResolver: createActorResolver(profile.identity),
		fetch,
		requestLock,
		stores
	});
}

export function createOAuthClient(
	config: ResolvedConfig,
	flow?: AuthorizationState | null,
	requestLock: RequestLock = clientRequestLock(config),
	options: ClientOptions = {}
): OAuthClient {
	const bind = (store: Store<Did, StoredSession>) => {
		const pinned = options.pinned ? pinnedStore(store) : store;
		return options.identity ? boundStore(pinned, options.identity) : pinned;
	};
	const wiring: Wiring = options.store
		? { sessions: authorizationSessions(bind(options.store), flow, requestLock, config.scopeReplay), requestLock, fetch: config.fetch }
		: wireSessions(
				config.resolveSessions() as Store<Did, StoredSession>,
				(store, lock) => authorizationSessions(bind(store), flow, lock, config.scopeReplay),
				requestLock,
				config.fetch
			);
	return buildOAuthClient(config, config, wiring, {
		states: config.resolveStates() as OAuthClientStores['states'],
		...config.discovery
	});
}
