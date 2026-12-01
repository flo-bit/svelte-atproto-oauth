// A Worker as an app would deploy it: the built library, the session store on the Durable Object
// binding, callback state in KV. Each Miniflare worker running this file is its own isolate.
import { createAtprotoAuth } from '../../dist/server/index.mjs';
import { cloudflareSessions, cloudflareKV } from '../../dist/server/stores/cloudflare.mjs';
export { OAuthSessionStore } from '../../dist/cloudflare/index.mjs';

const DID = 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa';
let auth;
// Random values are not allowed at module scope in workerd.
let isolate;

function setup(env) {
	return (auth ??= createAtprotoAuth({
		cookieSecret: 'TEST-ONLY-cookie-secret',
		// By name: resolved through `cloudflare:workers`, as on SvelteKit 3.
		sessions: cloudflareSessions('OAUTH_SESSION_STORE', { leaseMs: Number(env.LEASE_MS ?? 30000) }),
		states: cloudflareKV(env.OAUTH_STATES, { ttl: 600 }),
		// All OAuth traffic goes to the scripted authorization server Worker.
		fetch: (input, init) => env.AS.fetch(new Request(input, init)),
		actorResolver: {
			resolve: async () => ({ did: DID, handle: 'test.example.com', pds: 'https://pds.example.com' })
		}
	}));
}

async function seed(env, expiresAt) {
	const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
	const dpopKey = { ...(await crypto.subtle.exportKey('jwk', pair.privateKey)), alg: 'ES256' };
	const grant = await (await env.AS.fetch('https://as.example.com/test/grant', { method: 'POST' })).json();
	await cloudflareSessions(env.OAUTH_SESSION_STORE).set(DID, {
		dpopKey,
		authMethod: { method: 'none' },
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
		const api = setup(env).api;
		try {
			switch (url.pathname) {
				case '/seed':
					await seed(env, Number(url.searchParams.get('expiresAt')));
					return Response.json({ ok: true, isolate });
				case '/restore': {
					const restored = await api.restoreSession(DID, { refresh: url.searchParams.has('force') });
					if (!restored) return Response.json({ isolate, session: null });
					const tokenSet = await restored.session.getTokenSet();
					return Response.json({ isolate, session: { access: tokenSet.access_token, refresh: tokenSet.refresh_token } });
				}
				case '/grant':
					return Response.json({ isolate, grant: await api.getGrantInfo(DID) });
				case '/hold': {
					// Take the lock and "crash": never write, never release.
					const lease = crypto.randomUUID();
					const stub = env.OAUTH_SESSION_STORE.get(env.OAUTH_SESSION_STORE.idFromName(DID));
					const reply = await stub.fetch('https://do.invalid/', {
						method: 'POST', body: JSON.stringify({ op: 'acquire', lease, leaseMs: Number(url.searchParams.get('ms')) })
					});
					return Response.json({ lease, reply: await reply.json() });
				}
				case '/stale-write': {
					const stub = env.OAUTH_SESSION_STORE.get(env.OAUTH_SESSION_STORE.idFromName(DID));
					const reply = await stub.fetch('https://do.invalid/', {
						method: 'POST',
						body: JSON.stringify({ op: 'write', lease: url.searchParams.get('lease'), session: { tokenSet: { refresh_token: 'TEST-ONLY-stale' } } })
					});
					return Response.json(await reply.json());
				}
				case '/delete':
					await cloudflareSessions(env.OAUTH_SESSION_STORE).delete(DID);
					return Response.json({ ok: true });
			}
			return new Response('not found', { status: 404 });
		} catch (e) {
			return Response.json({ isolate, error: e?.name ?? 'Error', reason: e?.reason }, { status: 500 });
		}
	}
};
