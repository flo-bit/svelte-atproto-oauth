import type { Did } from '@atcute/lexicons';
import type { Store, StoredSession } from '@atcute/oauth-node-client';
import type { SessionWithHistory } from './authorization.js';
import type { ResolvedConfig } from './config.js';
import { clientRequestLock, type RequestLock } from './lock.js';

/** Marks a session store that brings its own distributed, fenced lock (see stores/d1.ts). */
export const SESSION_COORDINATOR = Symbol.for('svelte-atproto.session-coordinator');

/** One DID's session, held either as a read-only snapshot or under the store's exclusive lock. */
export interface SessionLease {
	/** False for a snapshot: nothing is locked, and writes are refused. */
	readonly exclusive: boolean;
	/** The stored session as of acquisition, then this lease's own write. */
	readonly session: SessionWithHistory | undefined;
	/** Local time until which a token request made under this lease may be in flight. */
	readonly deadline: number;
	/** Fenced write. Ends the lease. */
	set(session: SessionWithHistory): Promise<void>;
	/** Fenced delete. Ends the lease. */
	delete(): Promise<void>;
	/** Idempotent; a no-op after a write. */
	release(): Promise<void>;
}

/**
 * Longest wait for the lock inside an SDK session lookup. `@atcute/oauth-node-client` starts a
 * 30 s abort timer in `SessionGetter.get()` before it asks for the lock, with no way to pass a
 * later one through `restore()`, and checks it when the lock is granted and again after
 * resolving the issuer. Waiting 30 s would end in a timeout right after the lease was granted;
 * 20 s leaves 10 s for what follows.
 */
export const MAX_SESSION_WAIT_MS = 20_000;

export interface SessionCoordinator {
	/**
	 * Without options: waits (bounded) for the exclusive lock. With `unlessFreshFor`, returns a
	 * snapshot instead when the stored access token stays valid for at least that long, or when
	 * nothing is stored. `waitMs` shortens the wait for this call (it never lengthens it).
	 */
	begin(
		did: Did,
		options?: { unlessFreshFor?: number; patient?: boolean; waitMs?: number }
	): Promise<SessionLease>;
	readonly leaseMs: number;
}

export type CoordinatedSessionStore = Store<Did, StoredSession> & {
	[SESSION_COORDINATOR]: SessionCoordinator;
	keys(prefix: string): Promise<string[]>;
};

export function sessionCoordinator(store: unknown): SessionCoordinator | undefined {
	return (store as Partial<CoordinatedSessionStore> | undefined)?.[SESSION_COORDINATOR];
}

/** The lock could not be obtained in time, or was lost. Transient: retry the request. */
export class SessionLockError extends Error {
	constructor(public readonly reason: 'busy' | 'lease_lost' | 'lease_expiring' | 'unavailable') {
		super(`atproto-oauth: session lock ${reason}`);
		this.name = 'SessionLockError';
	}
}

export interface SessionTx {
	get(): Promise<SessionWithHistory | undefined>;
	set(session: SessionWithHistory): Promise<void>;
	delete(): Promise<void>;
}

/** A transaction as a store for that one DID, so existing store decorators apply to it. */
export function txStore(did: Did, tx: SessionTx): Store<Did, StoredSession> {
	return {
		get: async (key) => (key === did ? tx.get() : undefined),
		async set(key, session) {
			if (key !== did) throw new Error('Session transaction is bound to another account');
			await tx.set(session as SessionWithHistory);
		},
		async delete(key) {
			if (key === did) await tx.delete();
		},
		async clear() {
			throw new Error('Cannot clear a session transaction');
		}
	};
}

/**
 * Serializes work on one account's stored session. Plain stores use `requestLock`, which is only
 * as strong as that lock and the store's consistency. A coordinated store uses its own lock.
 * At most one write per transaction: a coordinated store's write also releases the lock.
 */
export function withSession<T>(
	config: ResolvedConfig,
	did: Did,
	operation: (tx: SessionTx) => Promise<T>,
	options: { readOnly?: boolean; patient?: boolean } = {}
): Promise<T> {
	return withStoredSession(
		config.resolveSessions() as Store<Did, StoredSession>,
		clientRequestLock(config), did, operation, options
	);
}

/** `withSession` for any session store and the lock that goes with it (see delegated.ts). */
export async function withStoredSession<T>(
	store: Store<Did, StoredSession>,
	lock: RequestLock,
	did: Did,
	operation: (tx: SessionTx) => Promise<T>,
	options: { readOnly?: boolean; patient?: boolean } = {}
): Promise<T> {
	const coordinator = sessionCoordinator(store);
	if (!coordinator) {
		return lock(`oauth-session-${did}`, () =>
			operation({
				get: async () => (await store.get(did)) as SessionWithHistory | undefined,
				set: async (session) => void (await store.set(did, session)),
				delete: async () => void (await store.delete(did))
			})
		);
	}
	if (options.readOnly) {
		// A linearizable read needs no lock when nothing is written afterwards.
		const refuse = async () => {
			throw new Error('Read-only session transaction');
		};
		return operation({
			get: async () => (await store.get(did)) as SessionWithHistory | undefined,
			set: refuse,
			delete: refuse
		});
	}
	const lease = await coordinator.begin(did, { patient: options.patient });
	try {
		return await operation({
			get: async () => lease.session,
			set: (session) => lease.set(session),
			delete: () => lease.delete()
		});
	} finally {
		await lease.release().catch(() => {});
	}
}
