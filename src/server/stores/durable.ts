import type { Did } from '@atcute/lexicons';
import type { StoredSession } from '@atcute/oauth-node-client';
import {
	OAuthSessionStore,
	type DurableObjectStorageLike
} from '../../cloudflare/session-object.js';
import type { SessionWithHistory } from '../authorization.js';
import {
	SESSION_COORDINATOR,
	SessionLockError,
	type CoordinatedSessionStore,
	type SessionLease
} from '../session-lock.js';
import {
	clamp,
	DEFAULT_LEASE_MS,
	DEFAULT_WAIT_MS,
	type StoreReply,
	type StoreRequest
} from './durable-protocol.js';

/** Minimal structural type for Cloudflare's `DurableObjectNamespace`. */
export interface DurableObjectNamespaceLike {
	idFromName(name: string): unknown;
	// eslint-disable-next-line @typescript-eslint/no-explicit-any
	get(id: any): { fetch(input: string, init?: RequestInit): Promise<Response> };
}

export interface DurableSessionOptions {
	/**
	 * Prefix for the object names. Set it when one namespace serves more than one OAuth client or
	 * network, so their sessions for the same account stay apart.
	 */
	namespace?: string;
	/** How long a refresh may hold the lock before others can take over. Default 30 s. */
	leaseMs?: number;
	/** How long a request waits for the lock before failing as temporarily unavailable. Default 10 s. */
	waitMs?: number;
}

export function isDurableObjectNamespaceLike(value: unknown): value is DurableObjectNamespaceLike {
	return (
		typeof value === 'object' &&
		value !== null &&
		typeof (value as DurableObjectNamespaceLike).idFromName === 'function' &&
		typeof (value as DurableObjectNamespaceLike).get === 'function'
	);
}

/**
 * Part of a lease kept for storing the result. A token request is cut off this long before the
 * lease can be taken over, so that a refreshed token is normally stored while the lock still holds.
 */
const commitReserve = (leaseMs: number) => clamp(leaseMs / 3, 0, 2_000, 10_000);
const ENDPOINT = 'https://oauth-session-store.invalid/';

/** Strongly consistent session store with a fenced refresh lock, on a Durable Object namespace. */
export function durableSessions(
	resolve: () => DurableObjectNamespaceLike | Promise<DurableObjectNamespaceLike>,
	options: DurableSessionOptions = {}
): CoordinatedSessionStore {
	const leaseMs = clamp(options.leaseMs, DEFAULT_LEASE_MS, 5_000, 120_000);
	const waitMs = clamp(options.waitMs, DEFAULT_WAIT_MS, 0, 60_000);
	const prefix = options.namespace ? `${options.namespace}:` : '';

	async function send(did: Did, message: StoreRequest): Promise<StoreReply> {
		let reply: StoreReply;
		try {
			const namespace = await resolve();
			const response = await namespace
				.get(namespace.idFromName(prefix + did))
				.fetch(ENDPOINT, { method: 'POST', body: JSON.stringify(message) });
			reply = (await response.json()) as StoreReply;
		} catch {
			// Do not surface the cause: transport errors can quote the request, which holds tokens.
			throw new SessionLockError('unavailable');
		}
		if ('error' in reply) {
			throw new SessionLockError(reply.error === 'lease_lost' ? 'lease_lost' : 'unavailable');
		}
		return reply;
	}

	/** Every message can be repeated safely, so one lost reply does not fail the request. */
	async function call(did: Did, message: StoreRequest): Promise<StoreReply> {
		try {
			return await send(did, message);
		} catch (error) {
			if (!(error instanceof SessionLockError) || error.reason !== 'unavailable') throw error;
			return send(did, message);
		}
	}

	async function read(did: Did): Promise<SessionWithHistory | undefined> {
		return (await call(did, { op: 'read' }) as { session?: SessionWithHistory }).session;
	}

	async function begin(
		did: Did,
		opts: { unlessFreshFor?: number; patient?: boolean } = {}
	): Promise<SessionLease> {
		const id = crypto.randomUUID();
		const started = Date.now();
		const reply = (await call(did, {
			op: 'acquire',
			lease: id,
			leaseMs,
			// A login that already exchanged its code waits out a running refresh instead of failing.
			waitMs: opts.patient ? Math.min(60_000, leaseMs + 2_000) : waitMs,
			...(opts.unlessFreshFor !== undefined ? { unlessFreshFor: opts.unlessFreshFor } : {})
		})) as Extract<StoreReply, { status: string }>;
		if (reply.status === 'busy') throw new SessionLockError('busy');
		let session = reply.session as SessionWithHistory | undefined;
		if (reply.status === 'current') {
			const refuse = async () => {
				throw new Error('atproto-oauth: this session snapshot is read-only');
			};
			return {
				exclusive: false,
				session,
				deadline: Infinity,
				set: refuse,
				delete: refuse,
				release: async () => {}
			};
		}
		let open = true;
		return {
			exclusive: true,
			get session() {
				return session;
			},
			// Counted from before the request was sent, so network delay shortens it, never extends it.
			deadline: started + reply.ttlMs - commitReserve(leaseMs),
			async set(next) {
				if (!open) throw new SessionLockError('lease_lost');
				await call(did, { op: 'write', lease: id, session: next as unknown as Record<string, unknown> });
				open = false;
				session = next;
			},
			async delete() {
				if (!open) throw new SessionLockError('lease_lost');
				await call(did, { op: 'remove', lease: id });
				open = false;
				session = undefined;
			},
			async release() {
				if (!open) return;
				open = false;
				await call(did, { op: 'release', lease: id });
			}
		};
	}

	return {
		get: (did) => read(did),
		// Unconditional replacements still queue behind a running refresh and fence it out.
		async set(did, session: StoredSession) {
			const lease = await begin(did, { patient: true });
			try {
				await lease.set(session as SessionWithHistory);
			} finally {
				await lease.release().catch(() => {});
			}
		},
		async delete(did) {
			const lease = await begin(did, { patient: true });
			try {
				await lease.delete();
			} finally {
				await lease.release().catch(() => {});
			}
		},
		async clear() {
			throw new Error('atproto-oauth: a Durable Object session store cannot be cleared as a whole');
		},
		[SESSION_COORDINATOR]: { begin, leaseMs }
	};
}

/**
 * The Durable Object's logic in this process, for development and tests. One "namespace" is one
 * shared set of objects; pass it to several `durableSessions()` to model separate isolates.
 * Sessions live in memory unless `storage` supplies somewhere to keep them.
 */
export function localSessionNamespace(
	storage: (name: string) => DurableObjectStorageLike = memoryStorage()
): DurableObjectNamespaceLike {
	const objects = new Map<string, OAuthSessionStore>();
	return {
		idFromName: (name) => name,
		get(name: string) {
			let object = objects.get(name);
			if (!object) objects.set(name, (object = new OAuthSessionStore({ storage: storage(name) })));
			return { fetch: (input, init) => object.fetch(new Request(input, init)) };
		}
	};
}

function memoryStorage(): (name: string) => DurableObjectStorageLike {
	const data = new Map<string, Map<string, unknown>>();
	return (name) => {
		let own = data.get(name);
		if (!own) data.set(name, (own = new Map()));
		const values = own;
		return {
			// Clone like real storage does, so callers cannot alias stored state.
			get: async <T>(key: string) =>
				values.has(key) ? (structuredClone(values.get(key)) as T) : undefined,
			put: async (key, value) => void values.set(key, structuredClone(value)),
			delete: async (key) => values.delete(key),
			deleteAll: async () => values.clear()
		};
	};
}
