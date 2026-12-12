// A Worker as an app would deploy it: the built library as a confidential client, sessions in
// the D1 database bound as OAUTH_DB, callback state in KV. Each Miniflare worker running this
// file is its own isolate.
import { createAtprotoAuth } from '../../dist/server/index.mjs';
import {
	cloudflareD1Sessions, cloudflareKV, d1SessionSchema, pruneD1Sessions,
	cloudflareD1IssuerMetadata, d1IssuerMetadataSchema
} from '../../dist/server/stores/cloudflare.mjs';

const DID = 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa';
const COORDINATOR = Symbol.for('svelte-atproto.session-coordinator');
let auth;
// Random values are not allowed at module scope in workerd.
let isolate;
const held = new Map();

function setup(env) {
	return (auth ??= createAtprotoAuth({
		origin: 'https://app.example.com',
		cookieSecret: 'TEST-ONLY-cookie-secret',
		clientAssertionKey: env.CLIENT_KEY,
		// By name: resolved through `cloudflare:workers`, as on SvelteKit 3.
		sessions: cloudflareD1Sessions('OAUTH_DB', { leaseMs: Number(env.LEASE_MS ?? 30000) }),
		states: cloudflareKV(env.OAUTH_STATES, { ttl: 600 }),
		issuerMetadataCache: cloudflareD1IssuerMetadata('APP_DB', { namespace: 'test' }),
		// All OAuth and PDS traffic goes to the scripted server Worker.
		fetch: (input, init) => env.AS.fetch(new Request(input, init)),
		actorResolver: {
			resolve: async () => ({ did: DID, handle: 'test.example.com', pds: 'https://pds.example.com' })
		}
	}));
}

async function seed(env, expiresAt) {
	const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
	const dpopKey = { ...(await crypto.subtle.exportKey('jwk', pair.privateKey)), alg: 'ES256' };
	const { kty, crv, x, y } = dpopKey;
	const grant = await (
		await env.AS.fetch('https://as.example.com/test/grant', { method: 'POST', body: JSON.stringify({ kty, crv, x, y }) })
	).json();
	await cloudflareD1Sessions(env.OAUTH_DB).set(DID, {
		dpopKey,
		authMethod: { method: 'private_key_jwt', kid: 'test-key' },
		tokenSet: {
			iss: 'https://as.example.com', sub: DID, aud: 'https://pds.example.com', scope: 'atproto',
			token_type: 'DPoP', access_token: grant.access_token, refresh_token: grant.refresh_token,
			expires_at: expiresAt
		},
		svelteAtprotoSessionId: 'TEST-generation',
		svelteAtprotoGrant: { issuedAt: Date.now(), refreshedAt: Date.now() }
	});
}

export default {
	async fetch(request, env) {
		const url = new URL(request.url);
		isolate ??= crypto.randomUUID();
		try {
			const api = setup(env).api;
			switch (url.pathname) {
				case '/migrate':
					await env.OAUTH_DB.prepare(d1SessionSchema()).run();
					await env.APP_DB.prepare(d1IssuerMetadataSchema()).run();
					return Response.json({ ok: true });
				case '/seed':
					await seed(env, Number(url.searchParams.get('expiresAt')));
					return Response.json({ ok: true, isolate });
				case '/restore': {
					const restored = await api.restoreSession(DID, { refresh: url.searchParams.has('force') });
					if (!restored) return Response.json({ isolate, session: null });
					const tokenSet = await restored.session.getTokenSet();
					// A real request to the PDS, signed with this grant's DPoP key.
					const ping = (await restored.session.handle('/xrpc/app.example.ping')).status;
					return Response.json({ isolate, ping, session: { access: tokenSet.access_token, refresh: tokenSet.refresh_token } });
				}
				case '/grant':
					return Response.json({ isolate, grant: await api.getGrantInfo(DID) });
				case '/hold': {
					// Take the lock and "crash": never write, never release.
					const lease = await cloudflareD1Sessions(env.OAUTH_DB, { leaseMs: Number(url.searchParams.get('ms')) })[COORDINATOR].begin(DID);
					const id = crypto.randomUUID();
					held.set(id, lease);
					return Response.json({ id, exclusive: lease.exclusive, left: lease.deadline - Date.now() });
				}
				case '/stale-write': {
					const lease = held.get(url.searchParams.get('id'));
					await lease.set({ ...lease.session, tokenSet: { ...lease.session.tokenSet, refresh_token: 'TEST-ONLY-stale' } });
					return Response.json({ ok: true });
				}
				case '/replica':
					// A read-replication session instead of the binding: must be refused.
					cloudflareD1Sessions(env.OAUTH_DB.withSession('first-unconstrained'));
					return Response.json({ ok: true });
				case '/row': {
					const row = await env.OAUTH_DB.prepare(
						`SELECT did, issued_at, refreshed_at, access_token_expires_at, confidential, issuer, written_at,
							lease_id IS NOT NULL AS locked, CAST(unixepoch('subsec') * 1000 AS INTEGER) AS now
						FROM oauth_sessions WHERE did = ?1`
					).bind(DID).first();
					return Response.json({ row });
				}
				case '/age':
					await env.OAUTH_DB.prepare('UPDATE oauth_sessions SET written_at = written_at - ?1').bind(Number(url.searchParams.get('days')) * 86400000).run();
					return Response.json({ ok: true });
				case '/prune':
					return Response.json({ deleted: await pruneD1Sessions(env.OAUTH_DB) });
				case '/delete':
					await cloudflareD1Sessions(env.OAUTH_DB).delete(DID);
					return Response.json({ ok: true });
			}
			return new Response('not found', { status: 404 });
		} catch (e) {
			return Response.json({ isolate, error: e?.name ?? 'Error', reason: e?.reason, binding: e?.bindingName, message: String(e?.message).slice(0, 120) }, { status: 500 });
		}
	}
};
