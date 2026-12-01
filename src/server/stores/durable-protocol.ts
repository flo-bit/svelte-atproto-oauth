/** Messages between a Worker and its `OAuthSessionStore` Durable Object (JSON over `stub.fetch`). */
export type StoreRequest =
	| { op: 'read' }
	| {
			op: 'acquire';
			/** Chosen by the caller, so a repeated request cannot take a second lease. */
			lease: string;
			/** Answer `current` without locking when the access token stays valid this long (ms). */
			unlessFreshFor?: number;
			waitMs?: number;
			leaseMs?: number;
	  }
	| { op: 'write'; lease: string; session: Record<string, unknown> }
	| { op: 'remove'; lease: string }
	| { op: 'release'; lease: string };

export type StoreReply =
	| { session?: Record<string, unknown> }
	| { status: 'current'; session?: Record<string, unknown> }
	| { status: 'granted'; session?: Record<string, unknown>; ttlMs: number }
	| { status: 'busy' }
	| { ok: true }
	| { error: 'lease_lost' | 'bad_request' | 'storage_failed' };

/** How long a lock holder may take before another caller can take over. */
export const DEFAULT_LEASE_MS = 30_000;
/** How long a caller waits for the lock before failing as temporarily unavailable. */
export const DEFAULT_WAIT_MS = 10_000;
/** A session that was not written (issued or refreshed) for this long is deleted. */
export const RETENTION_MS = 400 * 24 * 60 * 60 * 1000;

export function clamp(value: unknown, fallback: number, min: number, max: number): number {
	return typeof value === 'number' && Number.isFinite(value)
		? Math.min(max, Math.max(min, value))
		: fallback;
}
