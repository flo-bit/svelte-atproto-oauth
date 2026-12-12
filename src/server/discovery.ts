import { MemoryStore, type OAuthClientStores, type Store } from '@atcute/oauth-node-client';
import {
	atprotoAuthorizationServerMetadataValidator,
	oauthAuthorizationServerMetadataSchema,
	type AtprotoAuthorizationServerMetadata as Metadata
} from '@atcute/oauth-types';
import type { AtprotoNetwork } from '../network/index.js';

/** What OAuth clients learn about servers: public metadata and DPoP nonces, keyed by issuer or origin. */
export type Discovery = Required<Pick<OAuthClientStores, 'asMetadata' | 'prMetadata' | 'dpopNonces'>>;

/**
 * How long server metadata is kept. Nothing evicts an entry when a request with it fails, so
 * after a server moves an endpoint, sign-ins and revocations on this instance can fail for up
 * to this long. A token refresh fetches the metadata again first, which repairs the cache for
 * the next request, though that refresh still uses the old token endpoint. Two minutes keeps
 * that window short and still saves the fetch on almost every request of an active instance.
 */
const METADATA_TTL_MS = 2 * 60_000;

// Same byte ceiling as the SDK's authorization server metadata resolver.
export const MAX_METADATA_BYTES = 8192;

type Entry = { fetchedAt: number; metadata: string };

/** Trusted storage for public issuer metadata only. Keys are opaque. Preserve the original
 * timestamp (Unix ms), and do not overwrite newer entries with older ones. */
export type IssuerMetadataCache = Store<string, Entry>;

function fresh(time: number) {
	const age = Date.now() - time;
	return Number.isSafeInteger(time) && age >= 0 && age < METADATA_TTL_MS;
}

// The SDK schema allows arbitrary extension fields. Persist only its declared public fields.
function serialize(value: Metadata) {
	return JSON.stringify(value, Object.keys(oauthAuthorizationServerMetadataSchema.entries));
}

function sharedMetadata(store: IssuerMetadataCache, network?: AtprotoNetwork, origin?: string) {
	const front = cache<{ fetchedAt: number; value: Metadata }>(METADATA_TTL_MS);
	const key = (issuer: string) => JSON.stringify([
		origin, network?.isolated, network?.cacheKey('issuer'), issuer
	]);

	// One facade per SDK client. CachedGetter serializes get → network → set for a given
	// issuer within that client, even with noCache (it ignores the result of get then).
	// Date the fetch at lookup, not completion, so a slow writer can't renew old data.
	return (): Discovery['asMetadata'] => {
		const starts = cache<number>(METADATA_TTL_MS);
		return {
			async get(issuer) {
				network?.assertUrl(issuer);
				starts.set(issuer, Date.now());
				const hot = front.get(issuer);
				if (hot && fresh(hot.fetchedAt)) return hot.value;
				// CachedGetter treats store errors (including malformed JSON) as misses.
				const row = await store.get(key(issuer));
				if (!row || !fresh(row.fetchedAt) || typeof row.metadata !== 'string' ||
					row.metadata.length > MAX_METADATA_BYTES ||
					new TextEncoder().encode(row.metadata).length > MAX_METADATA_BYTES) return;
				const result = await atprotoAuthorizationServerMetadataValidator['~standard'].validate(
					JSON.parse(row.metadata)
				);
				if (result.issues || result.value.issuer !== issuer || !fresh(row.fetchedAt)) return;
				const newer = front.get(issuer);
				if (newer && newer.fetchedAt >= row.fetchedAt && fresh(newer.fetchedAt)) return newer.value;
				front.set(issuer, { fetchedAt: row.fetchedAt, value: result.value });
				return result.value;
			},
			async set(issuer, value) {
				const fetchedAt = starts.get(issuer);
				starts.delete(issuer);
				if (value.issuer !== issuer || fetchedAt === undefined || !fresh(fetchedAt)) return;
				const hot = front.get(issuer);
				if (hot && hot.fetchedAt > fetchedAt && fresh(hot.fetchedAt)) return;
				front.set(issuer, { fetchedAt, value });
				const metadata = serialize(value);
				if (new TextEncoder().encode(metadata).length <= MAX_METADATA_BYTES)
					await store.set(key(issuer), { fetchedAt, metadata });
			},
			async delete(issuer) {
				front.delete(issuer);
				await store.delete(key(issuer));
			},
			async clear() {
				front.clear();
				starts.clear();
				await store.clear();
			}
		};
	};
}

/** Typed from where it is used (`V` is inferred from `Discovery`), so no casts. */
const cache = <V>(ttl: number) => new MemoryStore<string, V>({ maxSize: 500, ttl });

/**
 * Caches for one auth instance, shared by every client built for it, so a restored session does
 * not fetch the server's metadata or get refused for a DPoP nonce on each request. They hold no
 * secrets and nothing per person. Entries expire when read; no timers (Workers).
 */
export function discoveryCaches(store?: IssuerMetadataCache, network?: AtprotoNetwork, origin?: string): Discovery {
	const local: Omit<Discovery, 'asMetadata'> = {
		prMetadata: cache(METADATA_TTL_MS),
		// As long as the SDK keeps its own; a stale nonce costs only the retry it would cost anyway.
		dpopNonces: cache(60_000)
	};
	if (!store) return { ...local, asMetadata: cache(METADATA_TTL_MS) };
	const shared = sharedMetadata(store, network, origin);
	// The client builders spread this object once per OAuthClient.
	return { ...local, get asMetadata() { return shared(); } };
}
