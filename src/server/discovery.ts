import { MemoryStore, type OAuthClientStores } from '@atcute/oauth-node-client';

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

/** Typed from where it is used (`V` is inferred from `Discovery`), so no casts. */
const cache = <V>(ttl: number) => new MemoryStore<string, V>({ maxSize: 500, ttl });

/**
 * Caches for one auth instance, shared by every client built for it, so a restored session does
 * not fetch the server's metadata or get refused for a DPoP nonce on each request. They hold no
 * secrets and nothing per person. Entries expire when read; no timers (Workers).
 */
export function discoveryCaches(): Discovery {
	return {
		asMetadata: cache(METADATA_TTL_MS),
		prMetadata: cache(METADATA_TTL_MS),
		// As long as the SDK keeps its own; a stale nonce costs only the retry it would cost anyway.
		dpopNonces: cache(60_000)
	};
}
