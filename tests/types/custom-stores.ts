// Type-level checks, compiled by `pnpm check` and never run. They fail the type check when a
// store an app could pass before delegated sessions existed stops being accepted.
import type { AtprotoAuthConfig, AnyStore, KeyListing } from '../../src/server/index.js';
import { memory } from '../../src/server/stores/memory.js';

/** A Map-backed store as an app might have written it, with a `keys()` of its own shape. */
class MapStore<V> {
	private readonly data = new Map<string, V>();
	get = (key: string) => this.data.get(key);
	set = (key: string, value: V) => void this.data.set(key, value);
	delete = (key: string) => void this.data.delete(key);
	clear = () => this.data.clear();
	keys(): IterableIterator<string> {
		return this.data.keys();
	}
}

/** The plain `Store` interface, with nothing besides. */
const plain: AnyStore = {
	get: async () => undefined,
	set: async () => {},
	delete: async () => {},
	clear: async () => {}
};

export const withOwnKeys: AtprotoAuthConfig = {
	sessions: new MapStore<unknown>(),
	states: () => new MapStore<unknown>(),
	delegated: { scope: 'atproto', sessions: new MapStore<unknown>() }
};
export const withoutKeys: AtprotoAuthConfig = {
	sessions: plain,
	states: plain,
	delegated: { scope: 'atproto', sessions: () => plain }
};

// `AnyStore` requires nothing about `keys`, in either direction.
type HasKeys = 'keys' extends keyof AnyStore ? true : false;
export const anyStoreNamesNoKeys: HasKeys = false;

// The shipped stores can list, which is what `delegated.list()` needs.
export const shipped: KeyListing = memory();
