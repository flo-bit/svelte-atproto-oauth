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

export function createOAuthClient(
	config: ResolvedConfig,
	flow?: AuthorizationState | null,
	requestLock: RequestLock = clientRequestLock(config),
	options: ClientOptions = {}
): OAuthClient {
	const raw = (options.store ?? config.resolveSessions()) as Store<Did, StoredSession>;
	const bind = (store: Store<Did, StoredSession>) => {
		const pinned = options.pinned ? pinnedStore(store) : store;
		return options.identity ? boundStore(pinned, options.identity) : pinned;
	};
	const coordinator = options.store ? undefined : sessionCoordinator(raw);
	let sessions: Store<Did, StoredSession>;
	let fetch = config.fetch;
	if (coordinator) {
		// The store brings its own distributed lock; `requestLock` is not involved for sessions.
		const base = config.fetch;
		const access = coordinate(coordinator, raw, (input, init) =>
			base ? base(input, init) : globalThis.fetch(input, init)
		);
		sessions = access.guard(authorizationSessions(bind(access.store), flow));
		const fallback = requestLock;
		requestLock = (name, operation) => {
			const did = sessionDid(name);
			return did ? access.lock(did, operation) : fallback(name, operation);
		};
		fetch = access.fetch;
	} else {
		sessions = authorizationSessions(bind(raw), flow, requestLock);
	}
	const stores = { sessions, states: config.resolveStates() } as OAuthClientStores;

	if (config.dev && !config.origin) {
		// Dev loopback (no public URL, no key). The library builds a
		// `client_id` from redirect_uris + scope. 127.0.0.1 is mandatory.
		return new OAuthClient({
			metadata: {
				redirect_uris: [`http://127.0.0.1:${config.devPort}${config.redirectPath}`],
				scope: config.scope
			},
			actorResolver: createActorResolver(config.identity),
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
			client_id: `${config.origin}${config.metadataPath}`,
			redirect_uris: [`${config.origin}${config.redirectPath}`],
			scope: config.scope,
			jwks_uri: `${config.origin}${config.jwksPath}`
		},
		keyset: [key],
		actorResolver: createActorResolver(config.identity),
		fetch,
		requestLock,
		stores
	});
}
