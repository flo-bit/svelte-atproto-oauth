/**
 * Durable Object that holds one account's OAuth session and the lock that guards its refresh.
 *
 * Export it from your Worker and bind it (see the README). It has no configuration and no
 * secrets: the Worker does the OAuth work, this object only stores, locks and fences.
 *
 * - One instance per account, named by DID. It is single-threaded and its storage is strongly
 *   consistent, so every read returns the last committed write.
 * - Writing needs the current lease. A lease is replaced only by granting another one, which
 *   happens only after it expired. A writer whose lease was taken over is therefore always
 *   refused (fencing), while a holder that is merely late and was not replaced can still commit.
 * - Waiting is bounded: `acquire` answers `busy` after `waitMs`.
 * - The lease is stored, so an eviction or restart cannot hand out a second lease early.
 *
 * Deliberately free of `cloudflare:workers` and SvelteKit imports: it must load in a plain
 * Worker entry, and the same code runs in Node for tests and local development.
 */
import {
	clamp,
	DEFAULT_LEASE_MS,
	DEFAULT_WAIT_MS,
	RETENTION_MS,
	type StoreReply,
	type StoreRequest
} from '../server/stores/durable-protocol.js';

export interface DurableObjectStorageLike {
	get<T = unknown>(key: string): Promise<T | undefined>;
	put<T>(key: string, value: T): Promise<void>;
	delete(key: string): Promise<boolean>;
	deleteAll?(): Promise<void>;
	setAlarm?(scheduledTime: number): Promise<void>;
}
export interface DurableObjectStateLike {
	readonly storage: DurableObjectStorageLike;
}

interface State {
	session?: Record<string, unknown>;
	lease?: { id: string; expiresAt: number };
	/** Lease of the last committed write or delete, so its repetition is recognized. */
	committed?: string;
	writtenAt?: number;
}

const KEY = 'state';
/** An object without a session is removed after this long. */
const CLEANUP_MS = 24 * 60 * 60 * 1000;

function accessTokenExpiry(session: Record<string, unknown> | undefined): number | undefined {
	const tokenSet = session?.tokenSet as { expires_at?: unknown } | undefined;
	return typeof tokenSet?.expires_at === 'number' ? tokenSet.expires_at : undefined;
}

export class OAuthSessionStore {
	readonly #storage: DurableObjectStorageLike;
	#state: Promise<State> | undefined;
	#waiters = new Set<() => void>();

	constructor(ctx: DurableObjectStateLike, _env?: unknown) {
		this.#storage = ctx.storage;
	}

	async fetch(request: Request): Promise<Response> {
		let message: StoreRequest;
		try {
			message = (await request.json()) as StoreRequest;
		} catch {
			return Response.json({ error: 'bad_request' }, { status: 400 });
		}
		try {
			return Response.json(await this.#handle(message));
		} catch {
			// Never echo storage errors: the stored value contains tokens.
			return Response.json({ error: 'storage_failed' }, { status: 500 });
		}
	}

	/** Deletes a session not issued or refreshed for `RETENTION_MS`, and empty leftovers. */
	async alarm(): Promise<void> {
		const state = await this.#load();
		const now = Date.now();
		const keepUntil = state.session
			? (state.writtenAt ?? now) + RETENTION_MS
			: state.lease && state.lease.expiresAt > now
				? state.lease.expiresAt + CLEANUP_MS
				: 0;
		if (keepUntil > now) {
			await this.#storage.setAlarm?.(keepUntil);
			return;
		}
		this.#state = undefined;
		if (this.#storage.deleteAll) await this.#storage.deleteAll();
		else await this.#storage.delete(KEY);
	}

	#load(): Promise<State> {
		return (this.#state ??= this.#storage.get<State>(KEY).then(
			(stored) => stored ?? {},
			(error) => {
				this.#state = undefined;
				throw error;
			}
		));
	}

	/** Memory only mirrors storage: after a failed write, read storage again. */
	async #persist(state: State): Promise<void> {
		try {
			await this.#storage.put(KEY, state);
		} catch (error) {
			this.#state = undefined;
			this.#wake();
			throw error;
		}
	}

	#wake(): void {
		const waiters = [...this.#waiters];
		this.#waiters.clear();
		for (const wake of waiters) wake();
	}

	/** Resolves on the next release or write, or after `ms`. */
	#changed(ms: number): Promise<void> {
		return new Promise((resolve) => {
			const done = () => {
				clearTimeout(timer);
				this.#waiters.delete(done);
				resolve();
			};
			const timer = setTimeout(done, ms);
			this.#waiters.add(done);
		});
	}

	async #handle(message: StoreRequest): Promise<StoreReply> {
		if (!message || typeof message !== 'object') return { error: 'bad_request' };
		if (message.op === 'read') return { session: (await this.#load()).session };
		if (typeof message.lease !== 'string' || !message.lease) return { error: 'bad_request' };
		switch (message.op) {
			case 'acquire':
				return this.#acquire(message);
			case 'write':
			case 'remove': {
				const state = await this.#load();
				// The reply to this request was lost and the caller repeated it.
				if (state.committed === message.lease) return { ok: true };
				if (state.lease?.id !== message.lease) return { error: 'lease_lost' };
				if (message.op === 'write') {
					if (!message.session || typeof message.session !== 'object')
						return { error: 'bad_request' };
					state.session = message.session;
					state.writtenAt = Date.now();
				} else {
					delete state.session;
					delete state.writtenAt;
				}
				state.committed = message.lease;
				delete state.lease;
				await this.#persist(state);
				await this.#storage.setAlarm?.(
					state.session ? state.writtenAt! + RETENTION_MS : Date.now() + CLEANUP_MS
				);
				this.#wake();
				return { ok: true };
			}
			case 'release': {
				const state = await this.#load();
				if (state.lease?.id === message.lease) {
					delete state.lease;
					await this.#persist(state);
					this.#wake();
				}
				return { ok: true };
			}
			default:
				return { error: 'bad_request' };
		}
	}

	async #acquire(message: Extract<StoreRequest, { op: 'acquire' }>): Promise<StoreReply> {
		const leaseMs = clamp(message.leaseMs, DEFAULT_LEASE_MS, 100, 120_000);
		const deadline = Date.now() + clamp(message.waitMs, DEFAULT_WAIT_MS, 0, 60_000);
		for (;;) {
			const state = await this.#load();
			const now = Date.now();
			// A repeated acquire keeps its lease instead of waiting for itself.
			if (state.lease?.id === message.lease && state.lease.expiresAt > now)
				return {
					status: 'granted',
					session: state.session,
					ttlMs: state.lease.expiresAt - now
				};
			if (typeof message.unlessFreshFor === 'number') {
				const expiry = accessTokenExpiry(state.session);
				// Nothing stored, or a token that is not about to expire: no lock is needed.
				if (!state.session || expiry === undefined || expiry > now + message.unlessFreshFor)
					return { status: 'current', session: state.session };
			}
			if (!state.lease || state.lease.expiresAt <= now) {
				state.lease = { id: message.lease, expiresAt: now + leaseMs };
				await this.#persist(state);
				// A lock taken for a login that never completes must not leave an object behind.
				if (!state.session) await this.#storage.setAlarm?.(now + CLEANUP_MS);
				return { status: 'granted', session: state.session, ttlMs: leaseMs };
			}
			const remaining = deadline - now;
			if (remaining <= 0) return { status: 'busy' };
			await this.#changed(Math.min(remaining, state.lease.expiresAt - now));
		}
	}
}
