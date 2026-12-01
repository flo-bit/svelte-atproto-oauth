import type { Store } from '@atcute/oauth-node-client';
import type { DurableObjectStorageLike } from '../../cloudflare/session-object.js';
import type { CoordinatedSessionStore } from '../session-lock.js';
import {
	durableSessions,
	isDurableObjectNamespaceLike,
	localSessionNamespace,
	type DurableObjectNamespaceLike,
	type DurableSessionOptions
} from './durable.js';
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
	list(options?: { cursor?: string }): Promise<{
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

function warnMissingBindingOnce(bindingName: string): void {
	if (warnedMissingBindings.has(bindingName)) return;
	warnedMissingBindings.add(bindingName);
	console.error(
		`[atproto-oauth] Cloudflare binding "${bindingName}" is not available outside dev. ` +
			'Add it to wrangler.jsonc and deploy with @sveltejs/adapter-cloudflare, ' +
			'or pass the binding directly.'
	);
}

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
): () => Store<K, V> | undefined;
export function cloudflareKV<K extends string, V>(
	namespace: KVNamespaceLike,
	opts?: CloudflareKVOptions
): Store<K, V>;
export function cloudflareKV<K extends string, V>(
	arg: string | KVNamespaceLike,
	opts: CloudflareKVOptions = {}
): Store<K, V> | (() => Store<K, V> | undefined) {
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

export class CloudflareDurableObjectBindingError extends Error {
	readonly bindingName: string;

	constructor(bindingName: string) {
		super(
			`atproto-oauth: Durable Object binding "${bindingName}" is not available. ` +
				'Bind the OAuthSessionStore class in wrangler.jsonc, add its migration, and export ' +
				'the class from the Worker entry (see the README).'
		);
		this.name = 'CloudflareDurableObjectBindingError';
		this.bindingName = bindingName;
	}
}

export interface CloudflareSessionsOptions extends DurableSessionOptions {
	/**
	 * Where sessions are kept when the app does not run in workerd (`vite dev`, `vite preview`,
	 * tests): Wrangler's local bindings cannot run a Durable Object that is defined in the app's
	 * own Worker. Default: memory. Pass a store such as `cloudflareKV('OAUTH_SESSIONS_DEV')` to
	 * stay signed in across dev-server restarts. Never used in workerd.
	 */
	local?: Store<string, unknown> | (() => Store<string, unknown> | undefined | null);
}

const inWorkerd = () =>
	(globalThis as { navigator?: { userAgent?: string } }).navigator?.userAgent ===
	'Cloudflare-Workers';

// On globalThis so that dev-server module reloads keep the locks and sessions of one process.
const LOCAL = Symbol.for('svelte-atproto.local-session-namespaces');
type LocalRegistry = Map<string, DurableObjectNamespaceLike>;

function localNamespace(
	key: string,
	local: CloudflareSessionsOptions['local']
): DurableObjectNamespaceLike {
	const registry = ((globalThis as Record<symbol, unknown>)[LOCAL] ??= new Map()) as LocalRegistry;
	let namespace = registry.get(key);
	if (!namespace) {
		const persistent = (name: string): DurableObjectStorageLike => {
			const store = () => (typeof local === 'function' ? local() : local) ?? undefined;
			const memory = new Map<string, unknown>();
			const id = `${name}#`;
			return {
				async get<T>(k: string) {
					const backing = store();
					return (backing ? await backing.get(id + k) : memory.get(k)) as T | undefined;
				},
				async put(k, value) {
					const backing = store();
					if (backing) await backing.set(id + k, value);
					else memory.set(k, structuredClone(value));
				},
				async delete(k) {
					const backing = store();
					if (backing) await backing.delete(id + k);
					else memory.delete(k);
					return true;
				}
			};
		};
		registry.set(key, (namespace = localSessionNamespace(persistent)));
	}
	return namespace;
}

let warnedLocalSessions = false;

/**
 * Strongly consistent session store with a distributed, fenced refresh lock, backed by the
 * `OAuthSessionStore` Durable Object (export it from `@svelte-atproto/oauth/cloudflare`).
 * Use it for `sessions` only; keep `states` in KV.
 *
 * - `cloudflareSessions(bindingName)` resolves the binding like `cloudflareKV(name)` does.
 * - `cloudflareSessions(namespace)` takes a `DurableObjectNamespace` directly.
 *
 * Outside workerd (`vite dev`/`preview`) the same logic runs in this process; see `local`.
 */
export function cloudflareSessions(
	binding: string | DurableObjectNamespaceLike,
	opts: CloudflareSessionsOptions = {}
): CoordinatedSessionStore {
	const { local, ...options } = opts;
	if (typeof binding !== 'string') {
		if (!isDurableObjectNamespaceLike(binding)) {
			throw new TypeError(
				'atproto-oauth: cloudflareSessions() expected a Durable Object namespace or binding name'
			);
		}
		return durableSessions(() => binding, options);
	}
	return durableSessions(async () => {
		if (!inWorkerd()) {
			if (!dev && !building && !warnedLocalSessions) {
				warnedLocalSessions = true;
				console.warn(
					'[atproto-oauth] cloudflareSessions: not running in workerd, so OAuth sessions are ' +
						'kept in this process. This is expected for `vite preview` only.'
				);
			}
			return localNamespace(`${binding}:${options.namespace ?? ''}`, local);
		}
		const find = (env: EnvRecord | undefined) =>
			readBinding(env, binding, isDurableObjectNamespaceLike);
		let platformEnv: EnvRecord | undefined;
		try {
			platformEnv = (getRequestEvent().platform as unknown as { env?: EnvRecord } | undefined)?.env;
		} catch {
			// Outside a SvelteKit request context.
		}
		let namespace = find(platformEnv) ?? find(workersEnv);
		if (!namespace && !workersEnvLoaded) {
			await loadWorkersEnv();
			namespace = find(workersEnv);
		}
		if (!namespace) {
			warnMissingBindingOnce(binding);
			throw new CloudflareDurableObjectBindingError(binding);
		}
		return namespace;
	}, options);
}
