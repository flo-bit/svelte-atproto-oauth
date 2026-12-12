import type { Store } from '@atcute/oauth-node-client';
import type { IssuerMetadataCache } from '../discovery.js';
import { d1IssuerMetadata } from './d1-issuer.js';
import type { CoordinatedSessionStore } from '../session-lock.js';
import {
	assertPrimary,
	DEFAULT_D1_SESSION_TABLE,
	d1Sessions,
	d1SessionSchema,
	isD1DatabaseLike,
	type D1DatabaseLike,
	type D1SessionOptions
} from './d1.js';
import { building, dev } from '$app/env';
import { getRequestEvent } from '$app/server';

/**
 * Minimal structural type for Cloudflare's `KVNamespace`. Avoids a peer
 * dependency on `@cloudflare/workers-types` while remaining assignable
 * from the real binding.
 */
export interface KVNamespaceLike {
	get(key: string, type: 'text'): Promise<string | null>;
	put(
		key: string,
		value: string,
		options?: { expirationTtl?: number }
	): Promise<void>;
	delete(key: string): Promise<void>;
	list(options?: { cursor?: string; prefix?: string }): Promise<{
		keys: { name: string }[];
		list_complete: boolean;
		cursor?: string;
	}>;
}

export interface CloudflareKVOptions {
	/** Per-key TTL in seconds. Cloudflare KV requires `expirationTtl >= 60`. */
	ttl?: number;
}

export class CloudflareKVBindingError extends Error {
	readonly bindingName: string;

	constructor(bindingName: string) {
		super(
			`atproto-oauth: Cloudflare KV binding "${bindingName}" is not available. ` +
				'Add it to wrangler.jsonc and deploy with @sveltejs/adapter-cloudflare, ' +
				'or pass a KVNamespace directly.'
		);
		this.name = 'CloudflareKVBindingError';
		this.bindingName = bindingName;
	}
}

type EnvRecord = Record<string, unknown>;

// Runtime-constructed specifier so non-Cloudflare builds (adapter-auto,
// adapter-node, Kit 2 adapter-cloudflare 7, Node tests) never fail trying
// to bundle `cloudflare:workers`, while workerd resolves it natively.
const WORKERS_MODULE = ['cloudflare', 'workers'].join(':');

let workersEnv: EnvRecord | undefined;
let workersEnvLoaded = false;
let workersEnvPromise: Promise<void> | undefined;
const warnedMissingBindings = new Set<string>();

function isKVNamespaceLike(value: unknown): value is KVNamespaceLike {
	return (
		typeof value === 'object' &&
		value !== null &&
		typeof (value as KVNamespaceLike).get === 'function' &&
		typeof (value as KVNamespaceLike).put === 'function' &&
		typeof (value as KVNamespaceLike).delete === 'function'
	);
}

function readBinding<T = KVNamespaceLike>(
	env: EnvRecord | undefined,
	bindingName: string,
	accept: (value: unknown) => value is T = isKVNamespaceLike as (value: unknown) => value is T
): T | undefined {
	if (!env) return undefined;
	try {
		const value = env[bindingName];
		return accept(value) ? value : undefined;
	} catch {
		// Adapter virtual modules throw when accessed during prerender/build.
		return undefined;
	}
}

function fromPlatformEnv(bindingName: string): KVNamespaceLike | undefined {
	try {
		// `App.Platform` is user-augmented; cast through unknown so the
		// store doesn't depend on `env` being declared in the user's app.d.ts.
		const platform = getRequestEvent().platform as unknown as
			| { env?: EnvRecord }
			| undefined;
		return readBinding(platform?.env, bindingName);
	} catch {
		// Outside a SvelteKit request context (e.g. build/prerender or direct call).
		return undefined;
	}
}

function fromPlatformProxy(bindingName: string): KVNamespaceLike | undefined {
	// `@sveltejs/adapter-cloudflare` 8 exposes Wrangler's `getPlatformProxy()`
	// on globalThis during `vite dev` / `vite preview` (Node SSR).
	const proxy = (
		globalThis as { __sveltekit_cloudflare_platform?: { env?: EnvRecord } }
	).__sveltekit_cloudflare_platform;
	return readBinding(proxy?.env, bindingName);
}

function loadWorkersEnv(): Promise<void> {
	if (!workersEnvPromise) {
		// Built-in `cloudflare:workers` availability is fixed for the runtime lifetime,
		// so caching both hits and misses avoids repeating doomed dynamic imports.
		workersEnvPromise = (
			import(/* @vite-ignore */ WORKERS_MODULE) as Promise<{ env?: EnvRecord }>
		).then(
			(mod) => {
				// Store without returning the env Proxy through Promise resolution,
				// which would probe `.then` and throw in adapter-cloudflare's prerender stub.
				workersEnv = mod.env;
				workersEnvLoaded = true;
			},
			() => {
				workersEnvLoaded = true;
			}
		);
	}
	return workersEnvPromise;
}

function lookupBindingSync(bindingName: string): KVNamespaceLike | undefined {
	return (
		fromPlatformEnv(bindingName) ??
		readBinding(workersEnv, bindingName) ??
		fromPlatformProxy(bindingName)
	);
}

function lookupD1Sync(bindingName: string): { db: D1DatabaseLike; local: boolean } | undefined {
	let platformEnv: EnvRecord | undefined;
	try {
		platformEnv = (getRequestEvent().platform as unknown as { env?: EnvRecord } | undefined)?.env;
	} catch {
		// Outside a SvelteKit request context (build, prerender, a scheduled handler).
	}
	// `vite dev` and `vite preview` run in Node; the adapter exposes Wrangler's local bindings.
	const proxy = (
		globalThis as { __sveltekit_cloudflare_platform?: { env?: EnvRecord } }
	).__sveltekit_cloudflare_platform;
	const deployed =
		readBinding(platformEnv, bindingName, isD1DatabaseLike) ??
		readBinding(workersEnv, bindingName, isD1DatabaseLike);
	if (deployed) return { db: deployed, local: !!proxy || dev };
	const local = readBinding(proxy?.env, bindingName, isD1DatabaseLike);
	return local && { db: local, local: true };
}

function warnMissingBindingOnce(bindingName: string): void {
	if (warnedMissingBindings.has(bindingName)) return;
	warnedMissingBindings.add(bindingName);
	console.error(
		`[atproto-oauth] Cloudflare binding "${bindingName}" is not available outside dev. ` +
			'Add it to wrangler.jsonc and deploy with @sveltejs/adapter-cloudflare, ' +
			'or pass the binding directly.'
	);
}

type KVStore<K extends string, V> = Store<K, V> & { keys(prefix: string): Promise<K[]> };

class CloudflareKVStore<K extends string, V> implements Store<K, V> {
	constructor(
		private readonly kv: KVNamespaceLike,
		private readonly ttl: number | undefined
	) {}

	async get(key: K): Promise<V | undefined> {
		const value = await this.kv.get(key, 'text');
		if (value === null) return undefined;
		return JSON.parse(value) as V;
	}

	async set(key: K, value: V): Promise<void> {
		const options = this.ttl !== undefined ? { expirationTtl: this.ttl } : undefined;
		await this.kv.put(key, JSON.stringify(value), options);
	}

	async delete(key: K): Promise<void> {
		await this.kv.delete(key);
	}

	/** Every key that starts with `prefix`. A KV listing can lag behind a write by a minute. */
	async keys(prefix: string): Promise<K[]> {
		const found: K[] = [];
		let cursor: string | undefined;
		do {
			const r = await this.kv.list({ prefix, cursor });
			for (const k of r.keys) if (k.name.startsWith(prefix)) found.push(k.name as K);
			cursor = r.list_complete ? undefined : r.cursor;
		} while (cursor);
		return found;
	}

	async clear(): Promise<void> {
		let cursor: string | undefined;
		do {
			const r = await this.kv.list({ cursor });
			for (const k of r.keys) await this.kv.delete(k.name);
			cursor = r.list_complete ? undefined : r.cursor;
		} while (cursor);
	}
}

class LazyCloudflareKVStore<K extends string, V> implements Store<K, V> {
	constructor(
		private readonly bindingName: string,
		private readonly ttl: number | undefined
	) {}

	private async resolve(): Promise<CloudflareKVStore<K, V>> {
		let ns = lookupBindingSync(this.bindingName);
		if (!ns && !workersEnvLoaded) {
			await loadWorkersEnv();
			ns = readBinding(workersEnv, this.bindingName);
		}
		if (!ns) {
			warnMissingBindingOnce(this.bindingName);
			throw new CloudflareKVBindingError(this.bindingName);
		}
		return new CloudflareKVStore<K, V>(ns, this.ttl);
	}

	async get(key: K): Promise<V | undefined> {
		return (await this.resolve()).get(key);
	}

	async set(key: K, value: V): Promise<void> {
		return (await this.resolve()).set(key, value);
	}

	async delete(key: K): Promise<void> {
		return (await this.resolve()).delete(key);
	}

	async clear(): Promise<void> {
		return (await this.resolve()).clear();
	}

	async keys(prefix: string): Promise<K[]> {
		return (await this.resolve()).keys(prefix);
	}
}

/**
 * Wrap a Cloudflare KV namespace as a `Store`.
 *
 * Two forms:
 * - `cloudflareKV(bindingName)` — factory that resolves `bindingName` per
 *   request from `event.platform.env` (SvelteKit 2) or `cloudflare:workers`
 *   `env` (SvelteKit 3 / adapter-cloudflare 8, including Vite's local
 *   platform proxy). In dev, returns `undefined` when the binding is missing
 *   so the in-memory fallback kicks in; outside dev, missing bindings log an
 *   error and reject with `CloudflareKVBindingError` instead of silently
 *   falling back to memory. **Recommended.**
 * - `cloudflareKV(namespace)` — direct: pass a `KVNamespace` binding yourself
 *   (wrap in a function if reading from `cloudflare:workers`, since bindings
 *   are unavailable during build/prerender).
 */
export function cloudflareKV<K extends string, V>(
	bindingName: string,
	opts?: CloudflareKVOptions
): () => KVStore<K, V> | undefined;
export function cloudflareKV<K extends string, V>(
	namespace: KVNamespaceLike,
	opts?: CloudflareKVOptions
): KVStore<K, V>;
export function cloudflareKV<K extends string, V>(
	arg: string | KVNamespaceLike,
	opts: CloudflareKVOptions = {}
): KVStore<K, V> | (() => KVStore<K, V> | undefined) {
	if (typeof arg === 'string') {
		return () => {
			const ns = lookupBindingSync(arg);
			if (ns) return new CloudflareKVStore<K, V>(ns, opts.ttl);
			if (dev || building) return undefined;
			return new LazyCloudflareKVStore<K, V>(arg, opts.ttl);
		};
	}
	if (!isKVNamespaceLike(arg)) {
		throw new TypeError(
			'atproto-oauth: cloudflareKV() expected a KVNamespace binding or binding name'
		);
	}
	return new CloudflareKVStore<K, V>(arg, opts.ttl);
}

export { d1IssuerMetadataSchema } from './d1-issuer.js';

/** Optional public issuer cache. Apply d1IssuerMetadataSchema() to the app database first. */
export function cloudflareD1IssuerMetadata(
	arg: string | D1DatabaseLike,
	options: { namespace: string }
): IssuerMetadataCache {
	if (typeof arg !== 'string') assertPrimary(arg);
	return d1IssuerMetadata(async () => {
		if (typeof arg !== 'string') return arg;
		let db = lookupD1Sync(arg)?.db;
		if (!db) {
			await loadWorkersEnv();
			db = readBinding(workersEnv, arg, isD1DatabaseLike);
		}
		if (!db) throw new CloudflareD1BindingError(arg);
		assertPrimary(db);
		return db;
	}, options.namespace);
}

export class CloudflareD1BindingError extends Error {
	readonly bindingName: string;

	constructor(bindingName: string) {
		super(
			`atproto-oauth: Cloudflare D1 binding "${bindingName}" is not available. ` +
				'Add it to d1_databases in wrangler.jsonc and deploy with ' +
				'@sveltejs/adapter-cloudflare, or pass the D1Database directly.'
		);
		this.name = 'CloudflareD1BindingError';
		this.bindingName = bindingName;
	}
}

// Local databases only (`vite dev`, `vite preview`): create the table on first use, so the app
// runs before `wrangler d1 migrations apply --local` did. A deployed database is never altered.
// One database can hold several tables (one per OAuth client or network).
const devSchemaReady = new WeakMap<object, Map<string, Promise<void>>>();
function withDevSchema(db: D1DatabaseLike, table: string | undefined): Promise<D1DatabaseLike> {
	const name = table ?? DEFAULT_D1_SESSION_TABLE;
	let tables = devSchemaReady.get(db);
	if (!tables) devSchemaReady.set(db, (tables = new Map()));
	let ready = tables.get(name);
	if (!ready) {
		const created = (async () => void (await db.prepare(d1SessionSchema(table)).all()))();
		tables.set(name, (ready = created));
		created.catch(() => tables.delete(name));
	}
	return ready.then(() => db);
}

const warnedMemorySessions = new Set<string>();

/**
 * Strongly consistent session store with a distributed, fenced refresh lock, in a D1 database.
 * Use it for `sessions` only; keep `states` in KV. The database should hold nothing else and
 * needs the table from `d1SessionSchema()`.
 *
 * - `cloudflareD1Sessions(bindingName)` resolves the binding like `cloudflareKV(name)` does:
 *   `event.platform.env` (SvelteKit 2), `cloudflare:workers` `env` (SvelteKit 3), or the
 *   adapter's local platform proxy in `vite dev`/`vite preview`, where it is a real local D1
 *   (the table is created there on first use). In dev a missing binding falls back to the
 *   in-memory default with a warning; outside dev every use rejects with
 *   `CloudflareD1BindingError`, never with a fallback.
 * - `cloudflareD1Sessions(database)` takes the `D1Database` binding itself. A `withSession()`
 *   object is refused with a `TypeError` right here: it may read from a replica.
 */
export function cloudflareD1Sessions(
	bindingName: string,
	opts?: D1SessionOptions
): () => CoordinatedSessionStore | undefined;
export function cloudflareD1Sessions(
	database: D1DatabaseLike,
	opts?: D1SessionOptions
): CoordinatedSessionStore;
export function cloudflareD1Sessions(
	arg: string | D1DatabaseLike,
	opts: D1SessionOptions = {}
): CoordinatedSessionStore | (() => CoordinatedSessionStore | undefined) {
	if (typeof arg !== 'string') {
		if (!isD1DatabaseLike(arg)) {
			throw new TypeError(
				'atproto-oauth: cloudflareD1Sessions() expected a D1Database binding or binding name'
			);
		}
		// A withSession() object is a mistake in the app's setup: say so at startup.
		assertPrimary(arg);
		return d1Sessions(() => arg, opts);
	}
	return () => {
		const found = lookupD1Sync(arg);
		if (found)
			return d1Sessions(
				() => (found.local ? withDevSchema(found.db, opts.table) : found.db),
				opts
			);
		if (dev || building) {
			if (dev && !building && !warnedMemorySessions.has(arg)) {
				warnedMemorySessions.add(arg);
				console.warn(
					`[atproto-oauth] D1 binding "${arg}" not found in dev: OAuth sessions are kept in memory.`
				);
			}
			return undefined;
		}
		return d1Sessions(async () => {
			let db = lookupD1Sync(arg)?.db;
			if (!db && !workersEnvLoaded) {
				await loadWorkersEnv();
				db = readBinding(workersEnv, arg, isD1DatabaseLike);
			}
			if (!db) {
				warnMissingBindingOnce(arg);
				throw new CloudflareD1BindingError(arg);
			}
			return db;
		}, opts);
	};
}

export {
	d1SessionSchema,
	pruneD1Sessions,
	D1SessionSchemaError,
	D1_SESSION_RETENTION_DAYS,
	DEFAULT_D1_SESSION_TABLE
} from './d1.js';
export type { D1DatabaseLike, D1SessionOptions } from './d1.js';
