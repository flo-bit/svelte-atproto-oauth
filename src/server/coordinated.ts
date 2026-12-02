import type { Did } from '@atcute/lexicons';
import type { Store, StoredSession } from '@atcute/oauth-node-client';
import type { SessionWithHistory } from './authorization.js';
import { grantKey } from './session-cookie.js';
import {
	MAX_SESSION_WAIT_MS,
	SessionLockError,
	type SessionCoordinator,
	type SessionLease
} from './session-lock.js';

/** The SDK refreshes when a token expires within 10-40 s; below this the lock is taken first. */
const LOCK_BELOW_MS = 45_000;

/** A refresh was about to be sent without the exclusive lock. Nothing has left this process. */
class RefreshNeedsLock extends Error {}

/**
 * A snapshot never writes: an attempt means the operation has to run again under the lock.
 * (The SDK deletes a session it found unusable; nothing has been sent or changed at that point.)
 */
function snapshot(session: SessionWithHistory | undefined, escalate: () => void): SessionLease {
	const refuse = async () => {
		escalate();
		throw new RefreshNeedsLock();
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

/**
 * Connects one SDK client to a store that has its own lock.
 *
 * Invariant, enforced where requests leave the process: a refresh-token request is sent only
 * while this client holds the exclusive lease whose stored session contains that very token, and
 * is cut off before that lease can expire. Everything else is an optimization on top of it.
 */
export function coordinate(
	coordinator: SessionCoordinator,
	raw: Store<Did, StoredSession>,
	transport: typeof globalThis.fetch
) {
	const active = new Map<Did, SessionLease>();
	/** Refreshed tokens of which it is not known whether they were stored. See `fetch`. */
	const unconfirmed = new Set<string>();
	const queues = new Map<Did, Promise<unknown>>();

	/** One operation per account at a time in this client, so `active` is unambiguous. */
	async function serialize<T>(did: Did, operation: () => Promise<T>): Promise<T> {
		const previous = queues.get(did);
		const current = (async () => {
			if (previous) await previous.catch(() => {});
			return operation();
		})();
		queues.set(did, current);
		try {
			return await current;
		} finally {
			if (queues.get(did) === current) queues.delete(did);
		}
	}

	async function run<T>(did: Did, lease: SessionLease, operation: () => Promise<T>): Promise<T> {
		active.set(did, lease);
		try {
			return await operation();
		} finally {
			active.delete(did);
		}
	}

	async function exclusively<T>(
		did: Did,
		operation: () => Promise<T>,
		patient = false,
		waitMs?: number
	): Promise<T> {
		const lease = await coordinator.begin(did, { patient, waitMs });
		try {
			return await run(did, lease, operation);
		} finally {
			await lease.release().catch(() => {});
		}
	}

	/** The SDK's lock around "read, refresh if needed, write". */
	const lock = <T>(did: Did, operation: () => Promise<T>): Promise<T> =>
		serialize(did, async () => {
			const started = Date.now();
			// Every token read asks the store, so a logout or new login elsewhere is seen at once.
			const lease = await coordinator.begin(did, { unlessFreshFor: LOCK_BELOW_MS });
			if (lease.exclusive) {
				try {
					return await run(did, lease, operation);
				} finally {
					await lease.release().catch(() => {});
				}
			}
			let escalated = false;
			try {
				return await run(did, snapshot(lease.session, () => (escalated = true)), operation);
			} catch (error) {
				if (!escalated && !(error instanceof RefreshNeedsLock)) throw error;
			}
			// A forced refresh, a token that became stale meanwhile, or a session to delete:
			// nothing was sent or changed yet, so start over under the lock. Both attempts run on
			// the SDK's one timer: the second wait gets what the first left.
			const left = Math.max(0, MAX_SESSION_WAIT_MS - (Date.now() - started));
			return exclusively(did, operation, false, left);
		});

	const store: Store<Did, StoredSession> = {
		get: async (did) => (active.has(did) ? active.get(did)!.session : raw.get(did)),
		async set(did, session) {
			const lease = active.get(did);
			if (!lease) throw new Error('atproto-oauth: session write outside its lock');
			const before = lease.session;
			try {
				await lease.set(session as SessionWithHistory);
			} catch (error) {
				// A refresh (same grant, new tokens) whose write got no answer at all.
				if (
					error instanceof SessionLockError && error.reason === 'unavailable' &&
					before && grantKey(before) === grantKey(session) &&
					before.tokenSet.refresh_token !== session.tokenSet.refresh_token
				) {
					for (const token of [session.tokenSet.refresh_token, session.tokenSet.access_token])
						if (token) unconfirmed.add(token);
				}
				throw error;
			}
		},
		async delete(did) {
			const lease = active.get(did);
			if (!lease) throw new Error('atproto-oauth: session delete outside its lock');
			await lease.delete();
		},
		async clear() {
			throw new Error('atproto-oauth: cannot clear a coordinated session store');
		}
	};

	/** Callback commits and SDK deletions arrive without a lock: give them one. */
	const guard = (decorated: Store<Did, StoredSession>): Store<Did, StoredSession> => ({
		get: (did, options) => decorated.get(did, options),
		set: async (did, session) =>
			void (active.has(did)
				? await decorated.set(did, session)
				: await serialize(did, () => exclusively(did, async () => decorated.set(did, session), true))),
		delete: async (did) =>
			void (active.has(did)
				? await decorated.delete(did)
				: await serialize(did, () => exclusively(did, async () => decorated.delete(did), true))),
		clear: () => store.clear()
	});

	const fetch: typeof globalThis.fetch = async (input, init) => {
		const method = init?.method ?? (input instanceof Request ? input.method : 'GET');
		const headers = new Headers(
			init?.headers ?? (input instanceof Request ? input.headers : undefined)
		);
		// Token requests are small form posts. Never buffer anything else (uploads, XRPC calls).
		if (
			method.toUpperCase() !== 'POST' ||
			!headers.get('content-type')?.toLowerCase().startsWith('application/x-www-form-urlencoded')
		)
			return transport(input, init);
		const request = new Request(input, init);
		const body = new URLSearchParams(await request.clone().text());
		// The SDK revokes a refreshed token it could not store (RFC 7009: a form post with
		// `token`). When the store gave no answer, the write may well be in: revoking would end
		// a grant that is stored and in use. And if it is not in, the token is lost either way,
		// so the request has no use. It is answered here as the server would, and not sent.
		if (!body.has('grant_type') && unconfirmed.has(body.get('token') ?? ''))
			return new Response(null, { status: 200 });
		if (body.get('grant_type') !== 'refresh_token') return transport(request);
		const token = body.get('refresh_token');
		const lease = [...active.values()].find(
			(candidate) => candidate.session?.tokenSet.refresh_token === token
		);
		if (!lease?.exclusive) throw new RefreshNeedsLock();
		const remaining = Math.floor(lease.deadline - Date.now());
		if (remaining <= 0) throw new SessionLockError('lease_expiring');
		// Keep the caller's own signal: the deadline is added to it, not put in its place.
		return transport(
			new Request(request, {
				signal: AbortSignal.any([request.signal, AbortSignal.timeout(remaining)])
			})
		);
	};

	return { store, guard, lock, fetch };
}
