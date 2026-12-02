import { fakeD1 } from './d1.mjs';
export const DID = 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa';
export const OTHER_DID = 'did:plc:bbbbbbbbbbbbbbbbbbbbbbbb';
export const POST = 'repo:app.example.post';
export const INCLUDE = 'include:app.example.authFull';
export const BLOB = 'blob?accept=image/*';
export const RPC = 'rpc:app.example.getFeed?aud=did:web:api.example.com%23appview';
export function memoryStore() {
	const data = new Map();
	return {
		data,
		get: async (k) => data.get(k),
		set: async (k, v) => {
			data.set(k, v);
		},
		delete: async (k) => {
			data.delete(k);
		},
		clear: async () => data.clear()
	};
}
/** The stored columns derived from a session, as the store writes them. */
function d1Columns(session) {
	const number = (value) => (Number.isFinite(value) ? Math.trunc(value) : null);
	return [
		JSON.stringify(session),
		number(session.svelteAtprotoGrant?.issuedAt),
		number(session.svelteAtprotoGrant?.refreshedAt),
		number(session.tokenSet?.expires_at),
		session.authMethod?.method === 'private_key_jwt' ? 1 : 0,
		session.tokenSet?.iss ?? null
	];
}
/**
 * The D1 store on an in-memory SQLite (see d1.mjs), with the `data` view the suites use to
 * inspect and edit stored sessions. An object handed out by `data.get` stays the same object
 * until the store writes that session, and edits made to it in place are written back before
 * the next query, as if the row had been edited.
 */
export async function d1Store(options, shared) {
	const { d1Sessions, d1SessionSchema } = await import('../../src/server/stores/d1.ts');
	const db = shared ?? fakeD1();
	db.sqlite.exec(d1SessionSchema());
	const sql = db.sqlite;
	const store = d1Sessions(() => db, options);
	const stored = (did) =>
		sql.prepare('SELECT session_json FROM oauth_sessions WHERE did = ?').get(did)?.session_json ?? null;
	const put = (did, session) =>
		sql.prepare(
			`INSERT INTO oauth_sessions (did, session_json, issued_at, refreshed_at,
				access_token_expires_at, confidential, issuer, written_at)
			VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, CAST(unixepoch('subsec') * 1000 AS INTEGER))
			ON CONFLICT(did) DO UPDATE SET session_json = ?2, issued_at = ?3, refreshed_at = ?4,
				access_token_expires_at = ?5, confidential = ?6, issuer = ?7`
		).run(did, ...d1Columns(session));
	const views = new Map();
	const sync = () => {
		for (const [did, view] of views) {
			if (stored(did) !== view.json) views.delete(did);
			else if (JSON.stringify(view.value) !== view.json) {
				put(did, view.value);
				view.json = JSON.stringify(view.value);
			}
		}
	};
	if (!shared) db.sync = sync;
	const dids = () => {
		sync();
		return sql.prepare('SELECT did FROM oauth_sessions WHERE session_json IS NOT NULL').all().map((row) => row.did);
	};
	store.db = db;
	/** The stored lease, to inspect or to expire as the passing of time would. */
	store.leaseOf = (did) => {
		const row = sql.prepare('SELECT lease_id, lease_expires_at FROM oauth_sessions WHERE did = ?').get(did);
		return row?.lease_id ? { id: row.lease_id, expiresAt: row.lease_expires_at } : undefined;
	};
	store.expireLease = (did) =>
		void sql.prepare('UPDATE oauth_sessions SET lease_expires_at = 0 WHERE did = ?').run(did);
	store.row = (did) => {
		sync();
		const row = sql.prepare('SELECT * FROM oauth_sessions WHERE did = ?').get(did);
		return row && { ...row };
	};
	store.data = {
		get(did) {
			sync();
			const json = stored(did);
			if (json === null) return undefined;
			if (views.get(did)?.json !== json) views.set(did, { json, value: JSON.parse(json) });
			return views.get(did).value;
		},
		has: (did) => (sync(), stored(did) !== null),
		set(did, session) {
			sync();
			views.delete(did);
			put(did, session);
		},
		delete(did) {
			views.delete(did);
			sql.prepare('DELETE FROM oauth_sessions WHERE did = ?').run(did);
		},
		keys: () => dids()[Symbol.iterator](),
		get size() {
			return dids().length;
		}
	};
	return store;
}
/** `ATPROTO_TEST_SESSIONS=d1` reruns a suite against the D1 store. */
export const d1Mode = process.env.ATPROTO_TEST_SESSIONS === 'd1';
export async function sessionStore() {
	return d1Mode ? d1Store() : memoryStore();
}
export function cookies() {
	const values = new Map();
	return {
		values,
		get: (k) => values.get(k),
		set: (k, v) => values.set(k, v),
		delete: (k) => values.delete(k),
		getAll: () => [...values].map(([name, value]) => ({ name, value })),
		serialize: (name, value) => `${name}=${encodeURIComponent(value)}; Path=/`
	};
}
export function event(path = '/') {
	return {
		url: new URL(path, 'https://client.example.com'),
		request: new Request(new URL(path, 'https://client.example.com')),
		cookies: cookies(),
		locals: {}
	};
}
export function browserSession(scope = 'atproto', did = DID) {
	return {
		info: { sub: did, aud: 'https://pds.example.com' },
		token: { scope, access: 'TEST-ONLY', refresh: 'TEST-ONLY', expires_at: Date.now() + 3600000 }
	};
}
export function storage() {
	const data = new Map();
	return {
		getItem: (k) => data.get(k) ?? null,
		setItem: (k, v) => data.set(k, String(v)),
		removeItem: (k) => data.delete(k),
		clear: () => data.clear(),
		key: (i) => [...data.keys()][i] ?? null,
		get length() {
			return data.size;
		}
	};
}
export function browserRuntime() {
	const t = (globalThis.authTest = {
		sessions: new Map(),
		revoked: [],
		assigned: [],
		replaced: []
	});
	// Model shared Web Locks so separate auth instances serialize like separate tabs.
	const pending = new Map();
	t.lockRequests = [];
	Object.defineProperty(globalThis, 'navigator', { configurable: true, value: { locks: {
		request(name, options, callback) {
			// The real SDK uses ifAvailable for opportunistic background cleanup.
			if (typeof options !== 'function') return Promise.resolve(callback(null));
			const operation = options;
			t.lockRequests.push(name);
			const previous = pending.get(name) ?? Promise.resolve();
			const result = previous.catch(() => {}).then(operation);
			pending.set(name, result);
			return result.finally(() => {
				if (pending.get(name) === result) pending.delete(name);
			});
		}
	} } });
	globalThis.localStorage = storage();
	globalThis.sessionStorage = storage();
	globalThis.window = {
		location: {
			pathname: '/',
			search: '',
			hash: '',
			assign: (s) => t.assigned.push(s),
			replace: (s) => t.replaced.push(s)
		},
		history: {
			replaceState: () => {
				window.location.hash = '';
			}
		}
	};
	return t;
}
// A session store with its own lock wraps the transport, so the SDK shim's default never applies.
const realFetch = globalThis.fetch;
function scriptedGlobalFetch() {
	globalThis.fetch = (...args) => (globalThis.authTest?.fetch ?? realFetch)(...args);
}
export function nodeRuntime() {
	scriptedGlobalFetch();
	const t = (globalThis.authTest = {
		did: DID,
		requests: [],
		tokens: new Map(),
		nextRefreshScope: null,
		event: event()
	});
	const metadata = {
		issuer: 'https://as.example.com',
		authorization_endpoint: 'https://as.example.com/authorize',
		token_endpoint: 'https://as.example.com/token',
		pushed_authorization_request_endpoint: 'https://as.example.com/par',
		revocation_endpoint: 'https://as.example.com/revoke',
		response_types_supported: ['code'],
		grant_types_supported: ['authorization_code', 'refresh_token'],
		token_endpoint_auth_methods_supported: ['none', 'private_key_jwt'],
		token_endpoint_auth_signing_alg_values_supported: ['ES256'],
		code_challenge_methods_supported: ['S256'],
		dpop_signing_alg_values_supported: ['ES256'],
		require_pushed_authorization_requests: true,
		authorization_response_iss_parameter_supported: true,
		client_id_metadata_document_supported: true
	};
	t.fetch = async (url, options = {}) => {
		const request = url instanceof Request ? url : new Request(url, options);
		const path = new URL(request.url).pathname;
		if (path === '/.well-known/oauth-protected-resource')
			return Response.json({
				resource: 'https://pds.example.com',
				authorization_servers: [metadata.issuer],
				bearer_methods_supported: ['header']
			});
		if (path === '/.well-known/oauth-authorization-server') return Response.json(metadata);
		const text = await request.text();
		const body = request.headers.get('content-type')?.includes('application/json')
			? new URLSearchParams(
					Object.entries(JSON.parse(text || '{}')).map(([k, v]) => [k, String(v)])
				)
			: new URLSearchParams(text);
		t.requests.push({ path, body, headers: request.headers });
		if (path === '/par' && t.parError)
			return Response.json({ error: t.parError, error_description: 'TEST-ONLY secret detail' }, { status: 400 });
		if (path === '/par')
			return Response.json({ request_uri: `urn:scripted:${t.requests.length}`, expires_in: 600 });
		if (path === '/revoke') return new Response(null, { status: 200 });
		if (path === '/token') {
			if (t.tokenError) throw new Error('SCRIPTED NETWORK OUTAGE');
			if (t.invalidGrant) return Response.json({ error: 'invalid_grant' }, { status: 400 });
			const value =
				body.get('grant_type') === 'refresh_token'
					? { did: DID, scope: t.nextRefreshScope ?? 'atproto' }
					: t.tokens.get(body.get('code'));
			if (!value) throw new Error('Unknown scripted authorization code');
			return Response.json({
				sub: value.did ?? DID,
				scope: value.scope,
				access_token: `TEST-ONLY-access-${t.requests.length}`,
				refresh_token: `TEST-ONLY-refresh-${t.requests.length}`,
				token_type: 'DPoP',
				expires_in: 3600
			});
		}
		throw new Error(`Unexpected network request: ${request.url}`);
	};
	return t;
}
