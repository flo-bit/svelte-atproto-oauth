import type { Did } from '@atcute/lexicons';
import type { StoredSession, Store } from '@atcute/oauth-node-client';
import {
	normalizeScope,
	preservesScopes,
	type Capability,
	type Scope
} from '../permissions/index.js';
import type { RequestLock } from './lock.js';
import type { ScopeReplay } from './scope-replay.js';

export interface AuthorizationHistory {
	version: 1;
	requestedScope: string[];
}
/** When this app received the grant and last rotated its tokens (this server's clock, ms). */
export interface GrantTimes {
	/** Absent for sessions stored before this was recorded. */
	issuedAt?: number;
	refreshedAt?: number;
}
export type SessionWithHistory = StoredSession & {
	svelteAtproto?: AuthorizationHistory;
	svelteAtprotoGrant?: GrantTimes;
	/** Login generation: survives refreshes/upgrades, but not logout or a new login. */
	svelteAtprotoSessionId?: string;
	/** Only on a delegated session: whose it is, and until when it may be used. */
	svelteAtprotoDelegated?: { version: 1; owner: Did; expiresAt: number };
};

/** Stored inside the OAuth library's single-use state, not a shared browser cookie. */
export interface AuthorizationState {
	kind: 'svelte-atproto/authorization';
	version: 1;
	requestedScope: string[];
	returnTo?: string;
	expectedDid?: Did;
	upgrade: boolean;
	/** New login's generation, or the existing generation for a permission upgrade. */
	sessionId?: string;
	/** Hash of a per-flow secret held only in the initiating browser's HttpOnly cookie. */
	browserBindingHash?: string;
	additionalScope?: string[];
	previousGrant?: string[];
	requirements?: readonly Capability[];
}

export function authorizationState(value: unknown): AuthorizationState | null {
	if (!value || typeof value !== 'object') return null;
	const state = value as Partial<AuthorizationState>;
	if (
		state.kind !== 'svelte-atproto/authorization' ||
		state.version !== 1 ||
		typeof state.upgrade !== 'boolean' ||
		!Array.isArray(state.requestedScope) ||
		state.requestedScope.some((s) => typeof s !== 'string')
	)
		return null;
	return state as AuthorizationState;
}

export function requestedScope(value: SessionWithHistory | undefined): string[] | null {
	const history = value?.svelteAtproto;
	return history?.version === 1 &&
		Array.isArray(history.requestedScope) &&
		history.requestedScope.every((s) => typeof s === 'string')
		? normalizeScope(history.requestedScope)
		: null;
}

export class AuthorizationUpgradeError extends Error {
	constructor(
		public readonly reason:
			| 'identity_mismatch'
			| 'stale_upgrade'
			| 'reduced_grant'
			| 'missing_identity'
	) {
		super(`Authorization failed: ${reason}`);
		this.name = 'AuthorizationUpgradeError';
	}
}

/** Decorates the existing adapter; extra metadata survives SDK refreshes without another store. */
export function authorizationSessions(
	store: Store<Did, StoredSession>,
	flow?: AuthorizationState | null,
	lock?: RequestLock,
	replay?: ScopeReplay
): Store<Did, StoredSession> {
	const snapshots = new Map<Did, SessionWithHistory>();
	return {
		async get(did) {
			const session = await store.get(did) as SessionWithHistory | undefined;
			if (session) snapshots.set(did, session);
			else snapshots.delete(did);
			return session;
		},
		delete: (did) => store.delete(did),
		clear: () => store.clear(),
		async set(did, session) {
			const commit = async () => {
				let previous: SessionWithHistory | undefined;
				try {
					previous = (await store.get(did)) as SessionWithHistory | undefined;
				} catch (e) {
					// A refresh has spent the old refresh token. Preserve the metadata from the
					// SDK's last successful read if the redundant history lookup fails.
					if (flow !== undefined) throw e;
					previous = snapshots.get(did);
				}
				if (flow) {
					if (flow.expectedDid && did !== flow.expectedDid)
						throw new AuthorizationUpgradeError('identity_mismatch');
					if (!normalizeScope(session.tokenSet.scope).includes('atproto'))
						throw new AuthorizationUpgradeError('missing_identity');
					if (flow.upgrade) {
						// The incoming cookie may predate logout. Check the stored login generation
						// under the commit lock, including when the same DID has logged in again.
						if (!previous || !flow.sessionId || previous.svelteAtprotoSessionId !== flow.sessionId)
							throw new AuthorizationUpgradeError('stale_upgrade');
						const history = requestedScope(previous);
						const latest = previous.tokenSet.scope;
						const carried = replay && history ? replay.history(history, latest) : history;
						// Check both directions: no lost concurrent requests and no stale replay.
						if (
							carried?.some((s) => !flow.requestedScope.includes(s)) ||
							(replay && !replay.accepts(flow, latest))
						)
							throw new AuthorizationUpgradeError('stale_upgrade');
						const conserved = replay?.conserved(latest, history) ?? latest;
						const preserves = replay?.preserves ?? preservesScopes;
						if (
							(flow.previousGrant && !preserves(session.tokenSet.scope, flow.previousGrant)) ||
							!preserves(session.tokenSet.scope, conserved)
						)
							throw new AuthorizationUpgradeError('reduced_grant');
					}
					// Every completed authorization, upgrades included, is a new grant at the server.
					const now = Date.now();
					await store.set(did, {
						...session,
						svelteAtproto: {
							version: 1,
							requestedScope: replay?.history(flow.requestedScope, session.tokenSet.scope)
								?? flow.requestedScope
						},
						svelteAtprotoGrant: { issuedAt: now, refreshedAt: now },
						svelteAtprotoSessionId: flow.sessionId ?? crypto.randomUUID()
					} as SessionWithHistory);
				} else if (flow === null) {
					// Legacy in-flight callback: its original request is unknown, unlike a refresh.
					const { svelteAtproto: _history, ...withoutHistory } = session as SessionWithHistory;
					const now = Date.now();
					await store.set(did, {
						...withoutHistory,
						svelteAtprotoGrant: { issuedAt: now, refreshedAt: now },
						svelteAtprotoSessionId: crypto.randomUUID()
					} as SessionWithHistory);
				} else {
					const before = previous?.svelteAtprotoGrant;
					const rotated =
						previous?.tokenSet.refresh_token !== session.tokenSet.refresh_token ||
						previous?.tokenSet.access_token !== session.tokenSet.access_token;
					const refreshedAt = rotated ? Date.now() : before?.refreshedAt;
					await store.set(did, {
						...session,
						svelteAtprotoGrant: {
							...(before?.issuedAt !== undefined ? { issuedAt: before.issuedAt } : {}),
							...(refreshedAt !== undefined ? { refreshedAt } : {})
						},
						...(previous?.svelteAtproto ? { svelteAtproto: previous.svelteAtproto } : {}),
						...(previous?.svelteAtprotoSessionId
							? { svelteAtprotoSessionId: previous.svelteAtprotoSessionId } : {})
					} as SessionWithHistory);
				}
			};
			// SDK refresh already holds this lock; callback commits do not.
			if (flow !== undefined && lock) await lock(`oauth-session-${did}`, commit);
			else await commit();
		}
	};
}

/** Migrates only the signed legacy cookie belonging to this restored DID, not today's config. */
export async function migrateRequestedScope(
	store: Store<Did, StoredSession>,
	did: Did,
	legacy: Scope
): Promise<void> {
	const stored = (await store.get(did)) as SessionWithHistory | undefined;
	if (stored && requestedScope(stored) === null) {
		await store.set(did, {
			...stored,
			svelteAtproto: { version: 1, requestedScope: normalizeScope(legacy) }
		} as SessionWithHistory);
	}
}
