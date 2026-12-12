import { MAX_METADATA_BYTES, type IssuerMetadataCache } from '../discovery.js';
import type { D1DatabaseLike } from './d1.js';

/** Standalone migration for the application database, not the OAuth sessions database. */
export function d1IssuerMetadataSchema(): string {
	return `CREATE TABLE IF NOT EXISTS oauth_issuer_metadata (
	cache_key TEXT PRIMARY KEY NOT NULL,
	metadata TEXT NOT NULL,
	fetched_at INTEGER NOT NULL
);`;
}

export function d1IssuerMetadata(database: () => Promise<D1DatabaseLike>, namespace: string): IssuerMetadataCache {
	if (typeof namespace !== 'string' || !namespace.trim() || namespace.length > 128)
		throw new TypeError('atproto-oauth: expected an issuer metadata namespace (1–128 characters)');
	const prefix = JSON.stringify(namespace) + ':';
	const keyFor = (key: string) => {
		const encoded = prefix + key;
		return new TextEncoder().encode(encoded).length <= 2048 ? encoded : undefined;
	};
	return {
		async get(key) {
			const id = keyFor(key);
			if (!id) return;
			const db = await database();
			const result = await db.prepare(`SELECT metadata, fetched_at AS fetchedAt FROM oauth_issuer_metadata
				WHERE cache_key = ? AND typeof(metadata) = 'text' AND length(CAST(metadata AS BLOB)) <= ?`)
				.bind(id, MAX_METADATA_BYTES).all<{ metadata: string; fetchedAt: number }>();
			return result.results?.[0];
		},
		async set(key, { metadata, fetchedAt }) {
			const id = keyFor(key);
			if (!id || !Number.isSafeInteger(fetchedAt) || typeof metadata !== 'string' ||
				new TextEncoder().encode(metadata).length > MAX_METADATA_BYTES) return;
			const db = await database();
			// One transaction; the cap is table-wide, even when apps share the database.
			await db.batch([
				db.prepare(`INSERT INTO oauth_issuer_metadata (cache_key, metadata, fetched_at) VALUES (?, ?, ?)
					ON CONFLICT(cache_key) DO UPDATE SET metadata = excluded.metadata, fetched_at = excluded.fetched_at
					WHERE fetched_at < excluded.fetched_at OR fetched_at > unixepoch('subsec') * 1000 OR typeof(fetched_at) != 'integer'`)
					.bind(id, metadata, fetchedAt),
				db.prepare(`DELETE FROM oauth_issuer_metadata WHERE rowid IN (
					SELECT rowid FROM oauth_issuer_metadata ORDER BY fetched_at DESC, rowid DESC LIMIT -1 OFFSET 500
				)`)
			]);
		},
		async delete(key) {
			const id = keyFor(key);
			if (!id) return;
			const db = await database();
			await db.prepare('DELETE FROM oauth_issuer_metadata WHERE cache_key = ?').bind(id).all();
		},
		async clear() {
			const db = await database();
			await db.prepare('DELETE FROM oauth_issuer_metadata WHERE instr(cache_key, ?) = 1').bind(prefix).all();
		}
	};
}
