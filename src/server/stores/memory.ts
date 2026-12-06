import { MemoryStore, type Store } from '@atcute/oauth-node-client';

export interface MemoryStoreOptions {
	/** TTL in milliseconds. Default: no expiry for sessions, 600_000 for states. */
	ttl?: number;
}

/** In-memory store. Like the other stores here it can list its keys (`keys(prefix)`). */
export function memory<K extends string, V>(
	opts: MemoryStoreOptions = {}
): Store<K, V> & { keys(prefix: string): Promise<K[]> } {
	const store = new MemoryStore<K, V>(opts.ttl !== undefined ? { ttl: opts.ttl } : undefined);
	// The SDK's store cannot list. Names only: whether a key is still there is asked of the store.
	const names = new Set<K>();
	let writes = 0;
	const sweep = () => {
		for (const key of [...names]) if (store.get(key) === undefined) names.delete(key);
	};
	return {
		get: (key) => store.get(key),
		set(key, value) {
			// Entries that expired unread would otherwise leave their names behind.
			if (opts.ttl !== undefined && ++writes % 256 === 0) sweep();
			names.add(key);
			store.set(key, value);
		},
		delete(key) {
			names.delete(key);
			store.delete(key);
		},
		clear() {
			names.clear();
			store.clear();
		},
		async keys(prefix) {
			sweep();
			return [...names].filter((key) => key.startsWith(prefix));
		}
	};
}
