import type { Store } from '@atcute/oauth-node-client';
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

function readBinding(env: EnvRecord | undefined, bindingName: string): KVNamespaceLike | undefined {
	if (!env) return undefined;
	try {
		const value = env[bindingName];
		return isKVNamespaceLike(value) ? value : undefined;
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
		`[atproto-oauth] Cloudflare KV binding "${bindingName}" is not available outside dev. ` +
			'Add it to wrangler.jsonc and deploy with @sveltejs/adapter-cloudflare, ' +
			'or pass a KVNamespace directly.'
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
