import { resolveConfig, type AtprotoAuthConfig } from './config.js';
import { createHandle } from './handle.js';
import { createHandlers, type Handlers } from './handlers.js';
import { createApi, type Api, type CurrentSession } from './api.js';
import { createDelegated, type DelegatedApi } from './delegated.js';
import type { Handle } from './kit.js';

export interface AtprotoAuth {
	/** Mount in `hooks.server.ts`: `export const handle = atproto.handle;` */
	handle: Handle;

	/**
	 * Raw request handlers, in case you want to mount them as real routes
	 * instead of relying on `handle`'s path interception. Each is a
	 * SvelteKit `RequestHandler`.
	 */
	handlers: Handlers;

	/**
	 * Imperative methods callable from server actions / remote functions
	 * (e.g. `await atproto.api.startLogin({ handle })` inside a form action).
	 */
	api: Api;

	/**
	 * Sessions on other accounts the signed-in person was approved for (a group, a shared
	 * account), through a second OAuth client. Needs `delegated` in the config. They are stored
	 * per person, never restored from a cookie, and never sign the browser in.
	 */
	delegated: DelegatedApi;
}

export function createAtprotoAuth(config: AtprotoAuthConfig): AtprotoAuth {
	const resolved = resolveConfig(config);
	return {
		handle: createHandle(resolved),
		handlers: createHandlers(resolved),
		api: createApi(resolved),
		delegated: createDelegated(resolved)
	};
}

export type { AtprotoAuthConfig, CurrentSession, Handlers, Api };
export type { LoginInput, PermissionInput } from './api.js';
export type {
	DelegatedApi, DelegatedDecision, DelegatedFailure, DelegatedGrant, DelegatedResult,
	DelegatedSession, DelegatedStartInput
} from './delegated.js';
export type { DelegatedConfig, KeyListing } from './config.js';
export type { IssuerMetadataCache } from './discovery.js';
export type { RequestLock } from './lock.js';
export { SessionLockError } from './session-lock.js';
export { referenceGrantLifetimes } from './grant.js';
export type { GrantInfo, GrantLifetimes, GrantLifetimesOption } from './grant.js';
export type { AuthorizationHistory, GrantTimes, SessionWithHistory } from './authorization.js';
export type { Capability, Scope, PermissionSnapshot } from '../permissions/index.js';
export { PermissionHistoryUnavailableError } from '../permissions/index.js';
export type { SessionsStore, StatesStore, AnyStore } from './config.js';
export type { Store, StoredSession, StoredState, OAuthSession } from '@atcute/oauth-node-client';
export type { Did } from '@atcute/lexicons';
export type { Client } from '@atcute/client';
