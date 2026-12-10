import { MemoryStore, type OAuthClientStores } from '@atcute/oauth-node-client';

/** What OAuth clients learn about servers: public metadata and DPoP nonces, keyed by issuer or origin. */
export type Discovery = Required<Pick<OAuthClientStores, 'asMetadata' | 'prMetadata' | 'dpopNonces'>>;

/**
 * Caches for one auth instance, shared by every client built for it, so a restored session does
 * not fetch the server's metadata or get refused for a DPoP nonce on each request. They hold no
 * secrets and nothing per person. Entries expire when read; no timers (Workers).
 */
export function discoveryCaches(): Discovery {
	// Metadata changes rarely; a forced refresh (`restore(did, { refresh: true })`) bypasses it.
	const metadata = () => new MemoryStore<string, never>({ maxSize: 500, ttl: 5 * 60_000 });
	return {
		asMetadata: metadata(),
		prMetadata: metadata(),
		// As long as the SDK keeps its own; a stale nonce costs only the retry it would cost anyway.
		dpopNonces: new MemoryStore<string, string>({ maxSize: 500, ttl: 60_000 })
	};
}
