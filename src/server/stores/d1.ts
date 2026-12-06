import type { Did } from '@atcute/lexicons';
import type { StoredSession } from '@atcute/oauth-node-client';
import type { SessionWithHistory } from '../authorization.js';
import {
	MAX_SESSION_WAIT_MS,
	SESSION_COORDINATOR,
	SessionLockError,
	type CoordinatedSessionStore,
	type SessionLease
} from '../session-lock.js';

/** Minimal structural types for Cloudflare's `D1Database`; no dependency on workers-types. */
export interface D1PreparedStatementLike {
	bind(...values: unknown[]): D1PreparedStatementLike;
	all<T = Record<string, unknown>>(): Promise<{ results?: T[] }>;
}
export interface D1DatabaseLike {
	prepare(sql: string): D1PreparedStatementLike;
	batch<T = Record<string, unknown>>(
		statements: D1PreparedStatementLike[]
	): Promise<{ results?: T[] }[]>;
}

export interface D1SessionOptions {
	/** Table name. Default `oauth_sessions`. Use one table per OAuth client or network. */
	table?: string;
	/** How long a refresh may hold the lock before others can take over. Default 30 s (2 to 60 s). */
	leaseMs?: number;
	/**
	 * How long a request waits for the lock before failing as temporarily unavailable. Default
	 * 10 s, at most 20 s: the OAuth SDK gives a session lookup 30 s in all, counted from before
	 * the wait, and what follows the wait (finding the authorization server) has to fit in too.
	 */
	waitMs?: number;
}

/** The session table is missing or lacks a column. Apply the migration (`d1SessionSchema()`). */
export class D1SessionSchemaError extends Error {
	constructor(public readonly table: string) {
		super(
			`atproto-oauth: D1 table "${table}" does not exist or does not have the expected columns. ` +
				'Add d1SessionSchema() to a migration of the OAuth database and apply it.'
		);
		this.name = 'D1SessionSchemaError';
	}
}

export const DEFAULT_D1_SESSION_TABLE = 'oauth_sessions';
const DEFAULT_LEASE_MS = 30_000;
const DEFAULT_WAIT_MS = 10_000;
/** A table from another schema is a setup mistake, not an outage: never retried. */
const SCHEMA_ERROR = /no such (table|column)|has no column/i;
/** A session that was not issued or refreshed for this long can be pruned. */
export const D1_SESSION_RETENTION_DAYS = 400;
const DAY_MS = 24 * 60 * 60 * 1000;
/** Committed lease ids kept per account, so a repeated write is recognized after later commits. */
const COMMITTED_HISTORY = 16;
/**
 * Upper bound on polls for one lock, one query each. With the backoff below, the default
 * patient wait (32 s) and the longest configurable one (62 s) both take about 20 polls, and at
 * most about 30 if every pause comes out at its shortest: under D1's 50 queries per invocation
 * on the free plan, with room for the rest of the request.
 */
const MAX_POLLS = 40;
/** The primary's own clock, in milliseconds. Never the Worker's: Workers disagree with each other. */
const NOW = "CAST(unixepoch('subsec') * 1000 AS INTEGER)";

function tableName(table: string | undefined): string {
	const name = table ?? DEFAULT_D1_SESSION_TABLE;
	if (!/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(name))
		throw new TypeError('atproto-oauth: invalid D1 session table name');
	return name;
}

/**
 * SQL that creates the session table. Put it in a migration of a D1 database that holds nothing
 * else: the rows contain refresh tokens and DPoP private keys.
 *
 * `did` is the session's key: the account's DID, or `delegated:<owner DID>/<account DID>` for a
 * delegated session.
 *
 * Besides the session itself the table has columns for bulk questions an app may ask, all in
 * milliseconds since the epoch: `issued_at` and `refreshed_at` (this server's clock when the
 * grant was received and last refreshed), `access_token_expires_at`, `issuer`, `confidential`
 * (1 for a confidential client) and `written_at` (the database's clock at the last write).
 */
export function d1SessionSchema(table?: string): string {
	const name = tableName(table);
	return `CREATE TABLE IF NOT EXISTS ${name} (
	did TEXT PRIMARY KEY,
	session_json TEXT,
	lease_id TEXT,
	lease_expires_at INTEGER,
	committed_leases TEXT NOT NULL DEFAULT '[]',
	issued_at INTEGER,
	refreshed_at INTEGER,
	access_token_expires_at INTEGER,
	confidential INTEGER,
	issuer TEXT,
	written_at INTEGER
) WITHOUT ROWID;
`;
}

export function isD1DatabaseLike(value: unknown): value is D1DatabaseLike {
	return (
		typeof value === 'object' &&
		value !== null &&
		typeof (value as D1DatabaseLike).prepare === 'function' &&
		typeof (value as D1DatabaseLike).batch === 'function'
	);
}

/**
 * Only the `D1Database` binding itself always runs on the primary. An object returned by
 * `db.withSession()` may read from a replica that lags behind, which is the very problem this
 * store exists to avoid. Such an object is recognizable by its `getBookmark` method.
 */
export function assertPrimary(db: unknown): asserts db is D1DatabaseLike {
	if (!isD1DatabaseLike(db))
		throw new TypeError('atproto-oauth: expected a D1Database binding');
	if (typeof (db as { getBookmark?: unknown }).getBookmark === 'function')
		throw new TypeError(
			'atproto-oauth: pass the D1Database binding itself, not a withSession() session. ' +
				'OAuth sessions must be read from the primary.'
		);
}

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));
const jitter = (ms: number) => ms * (0.75 + Math.random() * 0.5);
const clamp = (value: number | undefined, fallback: number, min: number, max: number) =>
	typeof value === 'number' && Number.isFinite(value) ? Math.min(max, Math.max(min, value)) : fallback;

/** Quick at first (a refresh takes well under a second), then slow, to stay within query limits. */
function pollDelay(attempt: number, waited: number, limit: number): number {
	if (waited >= 5_000) return jitter(Math.max(2_000, (limit - 5_000) / 15));
	return jitter(Math.min(1_000, 100 * 2 ** attempt));
}

interface Row {
	session_json: string | null;
	committed_leases: string | null;
}

function parse(json: string | null | undefined): SessionWithHistory | undefined {
	return json ? (JSON.parse(json) as SessionWithHistory) : undefined;
}
function committed(row: Pick<Row, 'committed_leases'> | undefined): string[] {
	try {
		const list: unknown = JSON.parse(row?.committed_leases ?? '[]');
		return Array.isArray(list) ? list.filter((id): id is string => typeof id === 'string') : [];
	} catch {
		return [];
	}
}
const number = (value: unknown): number | null =>
	typeof value === 'number' && Number.isFinite(value) ? Math.trunc(value) : null;

/**
 * Strongly consistent session store with a fenced refresh lock, on a D1 database.
 *
 * Every statement runs on the binding itself and therefore on the primary, also when read
 * replication is enabled for the database. The lock is a lease stored in the account's row:
 * taken with one conditional upsert, and ended by the conditional update that stores the session.
 * A holder whose lease was taken over matches no row and is refused.
 */
export function d1Sessions(
	resolve: () => D1DatabaseLike | Promise<D1DatabaseLike>,
	options: D1SessionOptions = {}
): CoordinatedSessionStore {
	const table = tableName(options.table);
	const leaseMs = clamp(options.leaseMs, DEFAULT_LEASE_MS, 2_000, 60_000);
	const waitMs = clamp(options.waitMs, DEFAULT_WAIT_MS, 0, MAX_SESSION_WAIT_MS);
	/**
	 * Part of a lease kept for storing the result: a token request is cut off this long before
	 * the lease can be taken over.
	 */
	const reserve = Math.ceil(Math.min(10_000, leaseMs / 3));

	const SQL = {
		read: `SELECT session_json, committed_leases FROM ${table} WHERE did = ?1`,
		state: `SELECT session_json,
			(access_token_expires_at IS NULL OR access_token_expires_at > ${NOW} + ?2) AS fresh,
			CASE WHEN lease_id IS NOT NULL AND lease_expires_at > ${NOW}
				THEN lease_expires_at - ${NOW} ELSE 0 END AS held_ms
			FROM ${table} WHERE did = ?1`,
		acquire: `INSERT INTO ${table} (did, lease_id, lease_expires_at, written_at)
			VALUES (?1, ?2, ${NOW} + ?3, ${NOW})
			ON CONFLICT(did) DO UPDATE SET
				lease_id = excluded.lease_id, lease_expires_at = excluded.lease_expires_at
			WHERE ${table}.lease_id IS NULL OR ${table}.lease_expires_at <= ${NOW}
				OR ${table}.lease_id = excluded.lease_id
			RETURNING session_json, committed_leases, lease_expires_at - ${NOW} AS ttl_ms`,
		write: `UPDATE ${table} SET session_json = ?3, lease_id = NULL, lease_expires_at = NULL,
				committed_leases = ?4, issued_at = ?5, refreshed_at = ?6,
				access_token_expires_at = ?7, confidential = ?8, issuer = ?9, written_at = ${NOW}
			WHERE did = ?1 AND lease_id = ?2 RETURNING did`,
		remove: `DELETE FROM ${table} WHERE did = ?1 AND lease_id = ?2 RETURNING did`,
		releaseEmpty: `DELETE FROM ${table} WHERE did = ?1 AND lease_id = ?2 AND session_json IS NULL`,
		release: `UPDATE ${table} SET lease_id = NULL, lease_expires_at = NULL
			WHERE did = ?1 AND lease_id = ?2`,
		clear: `DELETE FROM ${table}`,
		// A range, not LIKE: `%` and `_` are ordinary characters in a DID.
		keys: `SELECT did FROM ${table} WHERE did >= ?1 AND did < ?2 AND session_json IS NOT NULL`
	};

	/** A missing binding or a session object must surface as what it is, not as "unavailable". */
	async function database(): Promise<D1DatabaseLike> {
		const db = await resolve();
		assertPrimary(db);
		return db;
	}

	/** Never surface the cause: D1 errors can quote the statement, and callers log errors. */
	async function run<T>(operation: () => Promise<T>): Promise<T> {
		try {
			return await operation();
		} catch (error) {
			if (error instanceof Error && SCHEMA_ERROR.test(error.message))
				throw new D1SessionSchemaError(table);
			throw new SessionLockError('unavailable');
		}
	}

	/** For statements that are safe to repeat. D1 retries reads itself, never writes. */
	async function retried<T>(operation: () => Promise<T>, attempts: number): Promise<T> {
		for (let attempt = 1; ; attempt++) {
			try {
				return await run(operation);
			} catch (error) {
				const transient = error instanceof SessionLockError && error.reason === 'unavailable';
				if (!transient || attempt >= attempts) throw error;
				await sleep(jitter(100 * 3 ** (attempt - 1)));
			}
		}
	}

	const rows = async <T>(db: D1DatabaseLike, sql: string, ...values: unknown[]): Promise<T[]> =>
		(await db.prepare(sql).bind(...values).all<T>()).results ?? [];

	async function read(did: Did): Promise<SessionWithHistory | undefined> {
		const db = await database();
		return parse((await run(() => rows<Row>(db, SQL.read, did)))[0]?.session_json);
	}

	function snapshot(session: SessionWithHistory | undefined): SessionLease {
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

	async function begin(
		did: Did,
		opts: { unlessFreshFor?: number; patient?: boolean; waitMs?: number } = {}
	): Promise<SessionLease> {
		const db = await database();
		const id = crypto.randomUUID();
		// A login that already exchanged its code, and a logout, wait out a whole lease.
		const limit = opts.patient ? leaseMs + 2_000 : clamp(opts.waitMs, waitMs, 0, waitMs);
		const started = Date.now();
		for (let attempt = 0; ; attempt++) {
			let heldFor = 0;
			if (opts.unlessFreshFor !== undefined) {
				const state = (
					await run(() =>
						rows<{ session_json: string | null; fresh: number; held_ms: number }>(
							db, SQL.state, did, opts.unlessFreshFor
						)
					)
				)[0];
				// Nothing stored, or a token that is not about to expire: no lock is needed.
				if (!state?.session_json) return snapshot(undefined);
				if (state.fresh) return snapshot(parse(state.session_json));
				heldFor = state.held_ms;
			}
			if (heldFor <= 0) {
				// Counted from right before the attempt that was answered: time spent waiting for
				// the lock or on a failed attempt does not shorten the lease, while network delay
				// only ever does.
				let sent = 0;
				const granted = (
					await retried(() => {
						sent = Date.now();
						return rows<Row & { ttl_ms: number }>(db, SQL.acquire, did, id, leaseMs);
					}, 2)
				)[0];
				if (granted) {
					const ttl = number(granted.ttl_ms);
					if (ttl === null) throw new SessionLockError('unavailable');
					return lease(db, did, id, granted, sent + ttl - reserve);
				}
			}
			const waited = Date.now() - started;
			if (waited >= limit || attempt >= MAX_POLLS) throw new SessionLockError('busy');
			const delay = Math.min(limit - waited, pollDelay(attempt, waited, limit));
			// When the remaining lease time is known, do not sleep past its end.
			await sleep(heldFor > 0 ? Math.min(delay, heldFor + 20) : delay);
		}
	}

	function lease(
		db: D1DatabaseLike,
		did: Did,
		id: string,
		granted: Row,
		deadline: number
	): SessionLease {
		let session = parse(granted.session_json);
		// Only the lease holder writes this list, so it cannot have changed since it was granted.
		const history = [id, ...committed(granted).filter((other) => other !== id)].slice(
			0,
			COMMITTED_HISTORY
		);
		let open = true;

		/** True when the stored row shows that this lease's write is in. */
		const stored = (row: Row | undefined, next: SessionWithHistory) => {
			if (committed(row).includes(id)) return true;
			// The history is bounded; new tokens are the last evidence. Only new ones: a write
			// that keeps the tokens (request history, nothing else) finds them stored whether it
			// went in or not.
			const before = session?.tokenSet;
			const rotated =
				!before ||
				before.refresh_token !== next.tokenSet.refresh_token ||
				before.access_token !== next.tokenSet.access_token;
			const current = parse(row?.session_json)?.tokenSet;
			return (
				rotated &&
				!!current &&
				!!next.tokenSet.refresh_token &&
				current.refresh_token === next.tokenSet.refresh_token &&
				current.access_token === next.tokenSet.access_token
			);
		};

		async function write(next: SessionWithHistory): Promise<void> {
			const times = next.svelteAtprotoGrant;
			const values = [
				did, id, JSON.stringify(next), JSON.stringify(history),
				number(times?.issuedAt), number(times?.refreshedAt), number(next.tokenSet.expires_at),
				next.authMethod?.method === 'private_key_jwt' ? 1 : 0, next.tokenSet.iss
			];
			let done: boolean;
			try {
				// One transaction, one round trip: the conditional write, then what is stored now.
				// Repeating it is safe: the lease id matches at most once, and a repetition of a
				// write that is already in is recognized by the history.
				done = await retried(async () => {
					const [updated, after] = await db.batch<Row>([
						db.prepare(SQL.write).bind(...values),
						db.prepare(SQL.read).bind(did)
					]);
					return !!updated?.results?.length || stored(after?.results?.[0], next);
				}, 4);
			} catch (error) {
				if (!(error instanceof SessionLockError) || error.reason !== 'unavailable') throw error;
				// The write may be in although no reply arrived. Reporting a failure would make the
				// SDK revoke a token that is stored and in use, so look before giving up.
				const row = (await retried(() => rows<Row>(db, SQL.read, did), 2))[0];
				done = stored(row, next);
				if (!done) throw error;
			}
			if (!done) throw new SessionLockError('lease_lost');
		}

		async function remove(): Promise<void> {
			const done = await retried(async () => {
				const [deleted, after] = await db.batch<Row>([
					db.prepare(SQL.remove).bind(did, id),
					db.prepare(SQL.read).bind(did)
				]);
				// Repeated after a lost reply, the row is simply gone.
				return !!deleted?.results?.length || !after?.results?.[0]?.session_json;
			}, 4);
			if (!done) throw new SessionLockError('lease_lost');
		}

		return {
			exclusive: true,
			get session() {
				return session;
			},
			deadline,
			async set(next) {
				if (!open) throw new SessionLockError('lease_lost');
				await write(next);
				open = false;
				session = next;
			},
			async delete() {
				if (!open) throw new SessionLockError('lease_lost');
				await remove();
				open = false;
				session = undefined;
			},
			async release() {
				if (!open) return;
				open = false;
				// A lock taken for a login that never completed leaves no empty row behind.
				await retried(
					() =>
						db.batch([
							db.prepare(SQL.releaseEmpty).bind(did, id),
							db.prepare(SQL.release).bind(did, id)
						]),
					2
				);
			}
		};
	}

	async function exclusively(did: Did, operation: (lease: SessionLease) => Promise<void>) {
		const held = await begin(did, { patient: true });
		try {
			await operation(held);
		} finally {
			await held.release().catch(() => {});
		}
	}

	return {
		get: (did) => read(did),
		// Unconditional replacements still queue behind a running refresh and fence it out.
		set: (did, session: StoredSession) =>
			exclusively(did, (held) => held.set(session as SessionWithHistory)),
		delete: (did) => exclusively(did, (held) => held.delete()),
		/** Signs everyone out here. Does not revoke anything at the authorization servers. */
		async clear() {
			const db = await database();
			await run(() => rows(db, SQL.clear));
		},
		/** Every key with a stored session that starts with `prefix`, read from the primary. */
		async keys(prefix: string) {
			if (!prefix) throw new TypeError('atproto-oauth: a key prefix is required');
			const db = await database();
			const end = prefix.slice(0, -1) + String.fromCharCode(prefix.charCodeAt(prefix.length - 1) + 1);
			return (await run(() => rows<{ did: string }>(db, SQL.keys, prefix, end)))
				.map((row) => row.did)
				.filter((key) => key.startsWith(prefix));
		},
		[SESSION_COORDINATOR]: { begin, leaseMs }
	};
}

/**
 * Deletes sessions that were not issued or refreshed for `idleDays` (default 400; the reference
 * PDS stops accepting a refresh token after 3 months without use), and rows left by logins that
 * never completed. Call it from a scheduled handler, for example once a day. Returns the number
 * of rows deleted, at most `limit` (default 1000) per call; call again when it returns `limit`.
 * It scans the table: one row read per stored account. A row whose lock is held is left for
 * the next run.
 */
export async function pruneD1Sessions(
	db: D1DatabaseLike,
	options: { table?: string; idleDays?: number; limit?: number } = {}
): Promise<number> {
	assertPrimary(db);
	const table = tableName(options.table);
	const idleMs = clamp(options.idleDays, D1_SESSION_RETENTION_DAYS, 1, 36_500) * DAY_MS;
	try {
		// Taking the lock does not touch `written_at`, so an old row can be in use right now.
		const deleted = await db
			.prepare(
				`DELETE FROM ${table} WHERE did IN (SELECT did FROM ${table} WHERE
					(lease_id IS NULL OR lease_expires_at IS NULL OR lease_expires_at < ${NOW})
					AND ((session_json IS NOT NULL AND written_at < ${NOW} - ?1)
						OR (session_json IS NULL AND written_at < ${NOW} - ?2))
					LIMIT ?3)
				RETURNING did`
			)
			.bind(idleMs, DAY_MS, Math.trunc(clamp(options.limit, 1000, 1, 10_000)))
			.all();
		return deleted.results?.length ?? 0;
	} catch (error) {
		if (error instanceof Error && SCHEMA_ERROR.test(error.message))
			throw new D1SessionSchemaError(table);
		throw error;
	}
}
