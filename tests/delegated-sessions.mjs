import './support/register.mjs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { nodeRuntime, sessionStore, d1Store, memoryStore, event, DID, OTHER_DID } from './support/runtime.mjs';
import { fakeD1 } from './support/d1.mjs';

const { createAtprotoAuth } = await import('../src/server/index.ts');
const { resolveConfig } = await import('../src/server/config.ts');
const { restoreSession } = await import('../src/server/session.ts');
const { writeSessionCookie } = await import('../src/server/session-cookie.ts');
const { memory } = await import('../src/server/stores/memory.ts');
const { cloudflareKV } = await import('../src/server/stores/cloudflare.ts');
const { upstashRedis } = await import('../src/server/stores/upstash.ts');
const { d1Sessions, d1SessionSchema } = await import('../src/server/stores/d1.ts');

const secret = 'TEST-ONLY-cookie-secret';
/** The shared account every test acts as. The scripted server refreshes as this DID. */
const GROUP = DID;
const ALICE = OTHER_DID;
const BOB = 'did:plc:cccccccccccccccccccccccc';
const WRITE = 'repo:app.example.event';
const key = (owner, account = GROUP) => `delegated:${owner}/${account}`;

async function setup(delegated = {}, extra = {}) {
	const t = nodeRuntime();
	const sessions = await sessionStore(), states = memoryStore();
	// The suites' stores have no `keys`; the shipped ones do. Same data, listed.
	sessions.keys ??= async (prefix) => [...sessions.data.keys()].filter((k) => k.startsWith(prefix));
	const input = {
		cookieSecret: secret, sessions, states, scope: 'atproto',
		delegated: { scope: ['atproto', WRITE], ...delegated },
		...extra
	};
	return { t, sessions, states, input, config: resolveConfig(input), auth: createAtprotoAuth(input) };
}
/** Signs `browser` in as `did` through the main client. */
async function signIn(ctx, did, browser = ctx.t.event) {
	ctx.t.event = browser;
	ctx.t.did = did;
	await ctx.auth.api.startLogin({ handle: 'person.example.com' });
	const id = [...ctx.states.data.keys()].at(-1);
	ctx.t.tokens.set(id, { scope: 'atproto', did });
	browser.url = new URL(`/oauth/callback?state=${id}&code=${id}&iss=https://as.example.com`, browser.url);
	await assert.rejects(ctx.auth.handlers.callback(browser), (e) => e.status === 303 && e.location === '/');
	delete browser.locals.did;
	return browser;
}
/** Starts a delegated flow from the current browser; resolves the state id. */
async function start(ctx, options = {}) {
	const { url } = await ctx.auth.delegated.start({ account: GROUP, ...options });
	assert.match(url, /^https:\/\/as\.example\.com\/authorize\?/);
	return [...ctx.states.data.keys()].at(-1).replace(/^delegated:/, '');
}
function params(ctx, id, { scope = `atproto ${WRITE}`, did = GROUP, error } = {}) {
	ctx.t.tokens.set(`code-${id}`, { scope, did });
	return new URLSearchParams({
		state: id, iss: 'https://as.example.com', ...(error ? { error } : { code: `code-${id}` })
	});
}
async function finish(ctx, id, options = {}, browser = ctx.t.event) {
	ctx.t.event = browser;
	return ctx.auth.delegated.finish(params(ctx, id, options));
}
async function link(ctx, options) {
	const result = await finish(ctx, await start(ctx), options);
	assert.equal(result.ok, true, JSON.stringify(result));
	return result;
}
const exchanges = (ctx) =>
	ctx.t.requests.filter((r) => r.path === '/token' && r.body.get('grant_type') === 'authorization_code').length;
const revoked = (ctx) => ctx.t.requests.filter((r) => r.path === '/revoke').map((r) => r.body.get('token'));
// The SDK revokes a grant by its refresh token (its access token when it has none).
const grantToken = (record) => record.tokenSet.refresh_token ?? record.tokenSet.access_token;
const stored = (ctx) => [...ctx.sessions.data.keys()].filter((k) => k.startsWith('delegated:'));

test('delegated sessions need the config, a signed-in person and a scope the client declares', async () => {
	const plain = createAtprotoAuth({ cookieSecret: secret });
	nodeRuntime();
	await assert.rejects(plain.delegated.start({ account: GROUP }), /not configured/);
	await assert.rejects(plain.delegated.list(), /not configured/);

	const ctx = await setup();
	await assert.rejects(ctx.auth.delegated.start({ account: GROUP }), (e) => e.status === 401);
	await signIn(ctx, ALICE);
	await assert.rejects(
		ctx.auth.delegated.start({ account: GROUP, scope: 'atproto repo:*' }), (e) => e.status === 400
	);
	await assert.rejects(ctx.auth.delegated.start({ account: ' ' }), (e) => e.status === 400);
	assert.equal(ctx.t.requests.filter((r) => r.path === '/par').length, 1, 'only the sign-in asked the server');
	assert.equal(stored(ctx).length, 0);
});

test('a delegated flow uses its own client, stores the session under its owner and leaves the browser as it was', async () => {
	const ctx = await setup();
	const browser = await signIn(ctx, ALICE);
	const cookie = browser.cookies.get('did');
	const mainPar = ctx.t.requests.findLast((r) => r.path === '/par').body;

	const id = await start(ctx, { scope: ['atproto', WRITE], returnTo: '/groups', state: { then: 'post' } });
	const par = ctx.t.requests.findLast((r) => r.path === '/par').body;
	assert.equal(par.get('login_hint'), 'test.example.com');
	assert.equal(par.get('scope'), `atproto ${WRITE}`);
	assert.match(par.get('redirect_uri'), /\/oauth\/delegated\/callback$/);
	assert.match(mainPar.get('redirect_uri'), /\/oauth\/callback$/);
	assert.notEqual(par.get('client_id'), mainPar.get('client_id'), 'a second client, also for loopback');
	assert.equal(ctx.states.data.has(id), false, 'its state is not where the main callback looks');

	assert.deepEqual(await finish(ctx, id), {
		ok: true, owner: ALICE, account: GROUP, scope: ['atproto', WRITE],
		returnTo: '/groups', state: { then: 'post' }
	});
	assert.deepEqual(stored(ctx), [key(ALICE)]);
	assert.equal(ctx.sessions.data.has(GROUP), false, 'not a session a did cookie could restore');
	assert.equal(browser.cookies.get('did'), cookie);
	assert.equal((await restoreSession(browser, ctx.config)).did, ALICE);

	assert.deepEqual(await ctx.auth.delegated.list(), [GROUP]);
	assert.equal(await ctx.auth.delegated.has(GROUP), true);
	const restored = await ctx.auth.delegated.restore(GROUP);
	assert.equal(restored.did, GROUP);
	assert.equal(restored.owner, ALICE);
	assert.equal(restored.session.did, GROUP);
	assert.deepEqual((await restored.session.getTokenInfo()).scope, `atproto ${WRITE}`);
	const record = ctx.sessions.data.get(key(ALICE));
	assert.deepEqual(record.svelteAtproto.requestedScope, ['atproto', WRITE]);
	assert.equal(record.svelteAtprotoDelegated.owner, ALICE);
	// The loopback client is a public one: its grant ends after two weeks, whatever is configured.
	const days = (record.svelteAtprotoDelegated.expiresAt - Date.now()) / 86_400_000;
	assert.ok(days > 13.9 && days <= 14, `expires in ${days} days`);
});

test('a delegated callback cannot sign the browser in, at either callback', async () => {
	const ctx = await setup();
	const browser = await signIn(ctx, ALICE);
	const cookie = browser.cookies.get('did');
	const id = await start(ctx);

	// Sent to the main callback: nothing is exchanged, spent or set.
	for (const state of [id, `delegated:${id}`]) {
		browser.url = new URL(`/oauth/callback?${params(ctx, id)}`, browser.url);
		browser.url.searchParams.set('state', state);
		await assert.rejects(ctx.auth.handlers.callback(browser), (e) => e.location === '/?error=auth_failed');
	}
	assert.equal(exchanges(ctx), 1, 'only the sign-in exchanged a code');
	assert.equal(browser.cookies.get('did'), cookie);
	assert.equal(ctx.sessions.data.has(GROUP), false);
	assert.equal(ctx.states.data.has(`delegated:${id}`), true);

	// A main sign-in state sent to the delegated callback is unknown there.
	await ctx.auth.api.startLogin({ handle: 'person.example.com' });
	const main = [...ctx.states.data.keys()].at(-1);
	assert.deepEqual(await finish(ctx, main), { ok: false, reason: 'invalid_state' });
	assert.equal(ctx.states.data.has(main), true);

	// Finished where it belongs, the browser is still the person, in a signed-out browser too.
	assert.equal((await finish(ctx, id)).ok, true);
	assert.equal(browser.cookies.get('did'), cookie);
	assert.equal((await restoreSession(browser, ctx.config)).did, ALICE);
	assert.equal(await ctx.auth.api.restoreSession(GROUP), null);

	// Even a validly signed cookie naming the account restores nothing: no main session exists.
	const forged = event();
	await writeSessionCookie(
		forged.cookies, ctx.config, GROUP, ctx.sessions.data.get(key(ALICE)).svelteAtprotoSessionId ?? 'x'
	);
	assert.equal((await restoreSession(forged, ctx.config)).did, null);
});

test('the callback path is the app\'s own route: handle serves only the client metadata', async () => {
	const ctx = await setup();
	const browser = await signIn(ctx, ALICE);
	const cookie = browser.cookies.get('did');
	const id = await start(ctx, { returnTo: '/groups?tab=1' });
	// `handle` passes the callback on to the app, whose route calls finish().
	browser.url = new URL(`/oauth/delegated/callback?${params(ctx, id)}`, browser.url);
	browser.request = new Request(browser.url);
	const before = exchanges(ctx);
	assert.equal(await ctx.auth.handle({ event: browser, resolve: () => 'app route' }), 'app route');
	assert.equal(exchanges(ctx), before, 'nothing was finished on the way');
	assert.equal(stored(ctx).length, 0);
	assert.equal(ctx.auth.handlers.delegatedCallback, undefined);

	const result = await ctx.auth.delegated.finish();
	assert.deepEqual(
		{ ok: result.ok, returnTo: result.returnTo, account: result.account },
		{ ok: true, returnTo: '/groups?tab=1', account: GROUP }
	);
	assert.equal(browser.cookies.get('did'), cookie);
	assert.deepEqual(stored(ctx), [key(ALICE)]);
});

test('an expired state, or one that is not a delegated flow, is refused before any exchange', async () => {
	const ctx = await setup();
	await signIn(ctx, ALICE);
	const before = exchanges(ctx);
	const refused = async (id) => {
		assert.deepEqual(await finish(ctx, id), { ok: false, reason: 'invalid_state' });
		assert.equal(exchanges(ctx), before);
		assert.equal(stored(ctx).length, 0);
	};

	// The states store here never expires anything: the stored time is the only check.
	const expired = await start(ctx);
	ctx.states.data.get(`delegated:${expired}`).expiresAt = Date.now() - 1;
	await refused(expired);
	const timeless = await start(ctx);
	delete ctx.states.data.get(`delegated:${timeless}`).expiresAt;
	await refused(timeless);

	// A main flow's state filed under a delegated key, with everything else a delegated flow
	// has (owner, browser cookie), is still not one.
	for (const kind of ['svelte-atproto/authorization', undefined]) {
		const id = await start(ctx);
		const state = ctx.states.data.get(`delegated:${id}`).userState;
		if (kind) state.kind = kind;
		else delete state.kind;
		await refused(id);
	}
	const versioned = await start(ctx);
	ctx.states.data.get(`delegated:${versioned}`).userState.version = 2;
	await refused(versioned);

	// Untouched, a flow from the same browser finishes.
	assert.equal((await finish(ctx, await start(ctx))).ok, true);
});

test('a flow started by one person cannot be finished by another, or by nobody', async () => {
	const ctx = await setup();
	const browser = await signIn(ctx, ALICE);
	const first = await start(ctx, { returnTo: '/alice-only', state: { secret: 1 } });
	const second = await start(ctx);
	const third = await start(ctx);

	// Another browser, signed in as someone else: not its flow. Nothing is spent.
	const bob = await signIn(ctx, BOB, event());
	assert.deepEqual(await finish(ctx, first, {}, bob), { ok: false, reason: 'invalid_state' });
	assert.equal(ctx.states.data.has(`delegated:${first}`), true);

	// The same browser, by then signed in as someone else.
	const bobCookie = bob.cookies.get('did');
	const aliceCookie = browser.cookies.get('did');
	browser.cookies.set('did', bobCookie);
	assert.deepEqual(await finish(ctx, first, {}, browser), {
		ok: false, reason: 'owner_mismatch', account: GROUP
	});
	assert.equal(ctx.states.data.has(`delegated:${first}`), false, 'spent');

	// Signed out by then.
	browser.cookies.delete('did');
	assert.deepEqual(await finish(ctx, second, {}, browser), {
		ok: false, reason: 'signed_out', account: GROUP
	});

	assert.equal(exchanges(ctx), 2, 'no code was exchanged for either');
	assert.equal(stored(ctx).length, 0);

	// The person who started it still can.
	browser.cookies.set('did', aliceCookie);
	assert.equal((await finish(ctx, third, {}, browser)).ok, true);
	assert.deepEqual(stored(ctx), [key(ALICE)]);
	// And a spent state stays spent.
	assert.deepEqual(await finish(ctx, first, {}, browser), { ok: false, reason: 'invalid_state' });
});

test('a sign-in that was replaced or signed out does not count as the person', async () => {
	const ctx = await setup();
	const browser = await signIn(ctx, ALICE);
	await link(ctx);
	const stale = event();
	stale.cookies.set('did', browser.cookies.get('did'));
	const record = structuredClone(ctx.sessions.data.get(key(ALICE)));
	await ctx.auth.api.logout();
	// Signing out ends the person's own session only: the delegated one is neither removed
	// nor revoked.
	assert.deepEqual(ctx.sessions.data.get(key(ALICE)), record);
	assert.ok(!revoked(ctx).includes(grantToken(record)));
	ctx.t.event = stale;
	assert.equal(await ctx.auth.delegated.restore(GROUP), null);
	assert.deepEqual(await ctx.auth.delegated.list(), []);
	await assert.rejects(ctx.auth.delegated.start({ account: GROUP }), (e) => e.status === 401);
	await assert.rejects(ctx.auth.delegated.revoke(GROUP), (e) => e.status === 401);
	// The session is the person's, not the browser's: it is there again after signing in.
	await signIn(ctx, ALICE, event());
	assert.deepEqual(await ctx.auth.delegated.list(), [GROUP]);
	// To drop them with the sign-out: list and revoke first.
	for (const account of await ctx.auth.delegated.list()) await ctx.auth.delegated.revoke(account);
	await ctx.auth.api.logout();
	assert.ok(revoked(ctx).includes(grantToken(record)));
	await signIn(ctx, ALICE, event());
	assert.deepEqual(await ctx.auth.delegated.list(), []);
});

test("one owner cannot list, use or remove another owner's session", async () => {
	const ctx = await setup();
	await signIn(ctx, ALICE);
	await link(ctx);
	const record = structuredClone(ctx.sessions.data.get(key(ALICE)));

	await signIn(ctx, BOB, event());
	assert.deepEqual(await ctx.auth.delegated.list(), []);
	assert.equal(await ctx.auth.delegated.has(GROUP), false);
	assert.equal(await ctx.auth.delegated.restore(GROUP), null);
	await ctx.auth.delegated.revoke(GROUP);
	assert.deepEqual(stored(ctx), [key(ALICE)]);
	assert.deepEqual(revoked(ctx), []);

	// A record filed under the wrong person is not theirs either: it names its owner.
	ctx.sessions.data.set(key(BOB), record);
	assert.equal(await ctx.auth.delegated.has(GROUP), false);
	assert.deepEqual(await ctx.auth.delegated.list(), []);
	assert.equal(await ctx.auth.delegated.restore(GROUP), null);
	assert.equal(ctx.t.requests.filter((r) => r.body.get('grant_type') === 'refresh_token').length, 0);
});

test('accept sees the grant before it is stored; a rejection revokes it and keeps what was there', async () => {
	const seen = [];
	let decide = () => true;
	const ctx = await setup({ accept: (grant) => (seen.push(grant), decide(grant)) });
	await signIn(ctx, ALICE);
	// The authorization server names who approved, as a group host does.
	const scripted = ctx.t.fetch;
	ctx.t.fetch = async (...args) => {
		const response = await scripted(...args);
		const exchange = ctx.t.requests.at(-1)?.body.get('grant_type') === 'authorization_code';
		if (!exchange || !response.ok) return response;
		return Response.json({ ...(await response.json()), member: ALICE });
	};

	decide = () => {
		assert.equal(stored(ctx).length, 0, 'nothing is stored while the hook decides');
		return true;
	};
	await link(ctx, { scope: 'atproto' });
	const [grant] = seen;
	assert.deepEqual(
		{ owner: grant.owner, account: grant.account, scope: grant.scope, requested: grant.requestedScope },
		{ owner: ALICE, account: GROUP, scope: ['atproto'], requested: ['atproto', WRITE] }
	);
	assert.equal(grant.tokenResponse.member, ALICE);
	assert.equal(grant.tokenResponse.sub, GROUP);
	assert.ok(!('access_token' in grant.tokenResponse) && !('refresh_token' in grant.tokenResponse));
	assert.equal(grant.session.did, GROUP);
	const kept = structuredClone(ctx.sessions.data.get(key(ALICE)));

	decide = () => ({ reject: 'other-member' });
	const id = await start(ctx, { returnTo: '/groups', state: 7 });
	assert.deepEqual(await finish(ctx, id), {
		ok: false, reason: 'rejected', account: GROUP, owner: ALICE, rejection: 'other-member',
		returnTo: '/groups', state: 7
	});
	const newToken = ctx.t.requests.findLast((r) => r.path === '/revoke').body.get('token');
	assert.equal(revoked(ctx).length, 1);
	assert.notEqual(newToken, grantToken(kept), 'only the new grant is revoked');
	assert.deepEqual(ctx.sessions.data.get(key(ALICE)), kept);

	decide = () => false;
	assert.deepEqual(await finish(ctx, await start(ctx)), { ok: false, reason: 'rejected', account: GROUP, owner: ALICE });
	decide = () => {
		throw new Error('hook failed');
	};
	await assert.rejects(finish(ctx, await start(ctx)), /hook failed/);
	assert.equal(revoked(ctx).length, 3);
	assert.deepEqual(ctx.sessions.data.get(key(ALICE)), kept);
});

test('a new approval replaces the stored session and revokes the grant it replaced', async () => {
	const ctx = await setup();
	await signIn(ctx, ALICE);
	await link(ctx);
	const old = structuredClone(ctx.sessions.data.get(key(ALICE)));
	const before = await ctx.auth.delegated.restore(GROUP);
	await link(ctx);
	const current = ctx.sessions.data.get(key(ALICE));
	assert.notEqual(current.tokenSet.access_token, old.tokenSet.access_token);
	assert.deepEqual(revoked(ctx), [grantToken(old)]);
	// What a client learned about a server is kept between calls, not asked again each time.
	const caches = globalThis.authTest.oauthOptions.stores;
	await ctx.auth.delegated.restore(GROUP);
	for (const name of ['asMetadata', 'prMetadata', 'dpopNonces'])
		assert.equal(globalThis.authTest.oauthOptions.stores[name], caches[name], name);
	// An object restored from the old grant never touches the new one.
	await assert.rejects(before.session.getTokenInfo(true));
	assert.equal(ctx.sessions.data.get(key(ALICE)).tokenSet.access_token, current.tokenSet.access_token);
});

test('a refusal, another account and an outage are told apart, and store nothing', async () => {
	const ctx = await setup();
	await signIn(ctx, ALICE);
	assert.deepEqual(await finish(ctx, await start(ctx, { returnTo: '/g' }), { error: 'access_denied' }), {
		ok: false, reason: 'denied', account: GROUP, owner: ALICE, code: 'access_denied', returnTo: '/g'
	});
	assert.deepEqual(await finish(ctx, await start(ctx), { error: 'made_up <b>' }), {
		ok: false, reason: 'failed', account: GROUP, owner: ALICE
	});
	assert.deepEqual(await finish(ctx, await start(ctx), { did: BOB }), {
		ok: false, reason: 'account_mismatch', account: GROUP, owner: ALICE, authorized: BOB
	});
	assert.equal(revoked(ctx).length, 1, 'the grant for the other account is revoked');
	ctx.t.tokenError = true;
	assert.deepEqual(await finish(ctx, await start(ctx)), { ok: false, reason: 'unavailable', account: GROUP, owner: ALICE });
	ctx.t.tokenError = false;
	ctx.t.invalidGrant = true;
	assert.deepEqual(await finish(ctx, await start(ctx)), {
		ok: false, reason: 'failed', account: GROUP, owner: ALICE, code: 'invalid_grant'
	});
	assert.equal(stored(ctx).length, 0);
});

test('a session that could not be stored is revoked, and what was there stays', async () => {
	const own = memoryStore();
	own.keys = async (prefix) => [...own.data.keys()].filter((k) => k.startsWith(prefix));
	const ctx = await setup({ sessions: own });
	await signIn(ctx, ALICE);
	await link(ctx);
	const kept = structuredClone(own.data.get(key(ALICE)));
	const set = own.set;
	own.set = async () => {
		throw new Error('SCRIPTED STORAGE OUTAGE with TEST-ONLY-secret');
	};
	const warn = console.warn;
	const warned = [];
	console.warn = (...args) => warned.push(args.join(' '));
	try {
		assert.deepEqual(await finish(ctx, await start(ctx)), {
			ok: false, reason: 'unavailable', account: GROUP, owner: ALICE
		});
	} finally {
		console.warn = warn;
		own.set = set;
	}
	assert.ok(warned.length > 0 && !warned.join(' ').includes('TEST-ONLY-secret'), 'logs no error text');
	assert.equal(revoked(ctx).length, 1);
	assert.notEqual(revoked(ctx)[0], grantToken(kept));
	assert.deepEqual(own.data.get(key(ALICE)), kept);
	assert.equal((await ctx.auth.delegated.restore(GROUP)).did, GROUP);
});

test('two requests with one state exchange the code once', async () => {
	const ctx = await setup();
	await signIn(ctx, ALICE);
	const id = await start(ctx);
	const query = params(ctx, id);
	const results = await Promise.all([ctx.auth.delegated.finish(query), ctx.auth.delegated.finish(query)]);
	assert.deepEqual(results.map((r) => r.ok).sort(), [false, true]);
	assert.equal(exchanges(ctx), 2, 'the sign-in and one delegated exchange');
});

test('revoke removes the session here even when the authorization server cannot be reached', async () => {
	const ctx = await setup();
	await signIn(ctx, ALICE);
	await link(ctx);
	const token = grantToken(ctx.sessions.data.get(key(ALICE)));
	await ctx.auth.delegated.revoke(GROUP);
	assert.deepEqual(revoked(ctx), [token]);
	assert.deepEqual(await ctx.auth.delegated.list(), []);
	assert.equal(await ctx.auth.delegated.restore(GROUP), null);

	await link(ctx);
	const scripted = ctx.t.fetch;
	ctx.t.fetch = (url, options) =>
		String(url instanceof Request ? url.url : url).endsWith('/revoke')
			? Promise.reject(new Error('SCRIPTED OUTAGE'))
			: scripted(url, options);
	const warn = console.warn;
	console.warn = () => {};
	try {
		await ctx.auth.delegated.revoke(GROUP);
	} finally {
		console.warn = warn;
	}
	assert.equal(stored(ctx).length, 0);
});

test('a delegated session expires, and a refresh keeps its owner and renews it', async () => {
	const ctx = await setup({ sessionTtl: 3600 });
	await signIn(ctx, ALICE);
	await link(ctx);
	const first = structuredClone(ctx.sessions.data.get(key(ALICE)));
	assert.ok(Math.abs(first.svelteAtprotoDelegated.expiresAt - Date.now() - 3_600_000) < 5_000);

	ctx.sessions.data.get(key(ALICE)).svelteAtprotoDelegated.expiresAt -= 60_000;
	const restored = await ctx.auth.delegated.restore(GROUP, { refresh: true });
	assert.equal(restored.did, GROUP);
	const refreshed = ctx.sessions.data.get(key(ALICE));
	assert.notEqual(refreshed.tokenSet.refresh_token, first.tokenSet.refresh_token);
	assert.equal(refreshed.svelteAtprotoDelegated.owner, ALICE);
	assert.ok(refreshed.svelteAtprotoDelegated.expiresAt >= first.svelteAtprotoDelegated.expiresAt);
	assert.equal(refreshed.svelteAtprotoGrant.issuedAt, first.svelteAtprotoGrant.issuedAt);
	assert.deepEqual(refreshed.svelteAtproto, first.svelteAtproto);

	ctx.sessions.data.get(key(ALICE)).svelteAtprotoDelegated.expiresAt = Date.now() - 1;
	const refreshes = () => ctx.t.requests.filter((r) => r.body.get('grant_type') === 'refresh_token').length;
	const before = refreshes();
	assert.equal(await ctx.auth.delegated.has(GROUP), false);
	assert.deepEqual(await ctx.auth.delegated.list(), []);
	assert.equal(await ctx.auth.delegated.restore(GROUP, { refresh: true }), null);
	assert.equal(refreshes(), before, 'an expired session is never refreshed');
	assert.equal(stored(ctx).length, 0, 'and what was left of it is removed');
});

test('a session the authorization server ended reads as none; an outage does not', async () => {
	const ctx = await setup();
	await signIn(ctx, ALICE);
	await link(ctx);
	ctx.t.tokenError = true;
	await assert.rejects(ctx.auth.delegated.restore(GROUP, { refresh: true }));
	assert.deepEqual(stored(ctx), [key(ALICE)]);
	ctx.t.tokenError = false;
	ctx.t.invalidGrant = true;
	// Without a refresh the ended grant shows at the first request, not at restore.
	const lazy = await ctx.auth.delegated.restore(GROUP, { refresh: false });
	assert.equal(lazy.did, GROUP);
	assert.equal(ctx.t.requests.filter((r) => r.body.get('grant_type') === 'refresh_token').length, 1);
	assert.equal(await ctx.auth.delegated.restore(GROUP, { refresh: true }), null);
	assert.equal(stored(ctx).length, 0);
	assert.equal(await ctx.auth.delegated.restore(GROUP, { refresh: false }), null);
});

test('the delegated client metadata is its own document on the shared key', async () => {
	const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
	const jwk = { ...(await crypto.subtle.exportKey('jwk', pair.privateKey)), kid: 'test-key', alg: 'ES256' };
	const ctx = await setup(
		{ metadata: { client_name: 'Example', logo_uri: 'https://client.example.com/icon.png' } },
		{ origin: 'https://client.example.com', clientAssertionKey: JSON.stringify(jwk) }
	);
	const get = async (path) => {
		const e = event(path);
		ctx.t.event = e;
		return (await ctx.auth.handle({ event: e, resolve: () => new Response('app', { status: 404 }) })).json();
	};
	const main = await get('/oauth-client-metadata.json');
	const delegated = await get('/oauth/delegated/client-metadata.json');
	assert.equal(delegated.client_id, 'https://client.example.com/oauth/delegated/client-metadata.json');
	assert.deepEqual(delegated.redirect_uris, ['https://client.example.com/oauth/delegated/callback']);
	assert.equal(delegated.scope, `atproto ${WRITE}`);
	assert.equal(delegated.jwks_uri, main.jwks_uri);
	assert.equal(delegated.token_endpoint_auth_method, 'private_key_jwt');
	assert.equal(delegated.client_name, 'Example');
	assert.equal(delegated.logo_uri, 'https://client.example.com/icon.png');
	assert.notEqual(main.client_id, delegated.client_id);
	assert.equal(main.scope, 'atproto');
	assert.equal(main.client_name, undefined);
	assert.deepEqual(JSON.parse(JSON.stringify(ctx.auth.delegated.metadata)), delegated);

	// A confidential flow end to end: the assertion is made for the delegated client.
	await signIn(ctx, ALICE);
	await link(ctx);
	const exchange = ctx.t.requests.findLast((r) => r.body.get('grant_type') === 'authorization_code').body;
	assert.equal(exchange.get('client_id'), delegated.client_id);
	assert.ok(exchange.get('client_assertion'));
	const kept = ctx.sessions.data.get(key(ALICE));
	assert.equal(kept.authMethod.method, 'private_key_jwt');
	const days = (kept.svelteAtprotoDelegated.expiresAt - Date.now()) / 86_400_000;
	assert.ok(days > 89.9 && days <= 90, `expires in ${days} days`);

	// Without the feature the paths are the app's.
	nodeRuntime();
	const plain = createAtprotoAuth({ cookieSecret: secret });
	const e = event('/oauth/delegated/client-metadata.json');
	globalThis.authTest.event = e;
	assert.equal((await plain.handle({ event: e, resolve: () => new Response('app', { status: 404 }) })).status, 404);
});

test('delegated config is checked when the auth is created', () => {
	const make = (delegated) => () => createAtprotoAuth({ cookieSecret: secret, delegated });
	assert.throws(make({ scope: WRITE }), /atproto/);
	assert.throws(make({ scope: 'atproto', redirectPath: '/oauth/callback' }), /must differ/);
	assert.throws(make({ scope: 'atproto', metadataPath: '/oauth-client-metadata.json' }), /must differ/);
	assert.throws(make({ scope: 'atproto', metadataPath: '/x', redirectPath: '/x' }), /must differ/);
	assert.throws(make({ scope: 'atproto', sessionTtl: 0 }), /sessionTtl/);
	assert.doesNotThrow(make({ scope: 'atproto' }));
});

test('delegated sessions can live in a store of their own, and a store that cannot list says so', async () => {
	const own = memory();
	const ctx = await setup({ sessions: own });
	await signIn(ctx, ALICE);
	await link(ctx);
	assert.equal(stored(ctx).length, 0);
	assert.deepEqual(await own.keys('delegated:'), [key(ALICE)]);
	assert.deepEqual(await ctx.auth.delegated.list(), [GROUP]);

	const bare = memoryStore();
	const other = await setup({ sessions: bare });
	await signIn(other, ALICE);
	await link(other);
	assert.equal(await other.auth.delegated.has(GROUP), true);
	await assert.rejects(other.auth.delegated.list(), /cannot list/);
	// A store's own `keys` of another shape is accepted as a store, and refused only by list().
	bare.keys = () => bare.data.keys();
	await assert.rejects(other.auth.delegated.list(), /cannot list/);
	assert.equal((await other.auth.delegated.restore(GROUP)).did, GROUP);
});

test('the shipped stores list keys by prefix', async () => {
	const prefix = `delegated:${ALICE}/`;
	const wanted = [`${prefix}${GROUP}`, `${prefix}${BOB}`].sort();
	const noise = [ALICE, `delegated:${BOB}/${GROUP}`, `delegated:${ALICE}0/${GROUP}`];
	const fill = async (store) => {
		for (const name of [...wanted, ...noise]) await store.set(name, { tokenSet: { iss: 'x' } });
		return (await store.keys(prefix)).sort();
	};

	assert.deepEqual(await fill(memory()), wanted);
	const expiring = memory({ ttl: 1 });
	await expiring.set(wanted[0], {});
	await new Promise((resolve) => setTimeout(resolve, 5));
	assert.deepEqual(await expiring.keys(prefix), []);

	const kv = new Map();
	const namespace = {
		get: async (k) => kv.get(k) ?? null,
		put: async (k, v) => void kv.set(k, v),
		delete: async (k) => void kv.delete(k),
		async list({ prefix: p = '', cursor } = {}) {
			const names = [...kv.keys()].filter((k) => k.startsWith(p)).sort();
			const from = cursor ? Number(cursor) : 0;
			const done = from + 1 >= names.length;
			return {
				keys: names.slice(from, from + 1).map((name) => ({ name })),
				list_complete: done, cursor: done ? undefined : String(from + 1)
			};
		}
	};
	assert.deepEqual(await fill(cloudflareKV(namespace)), wanted);

	const db = fakeD1();
	db.sqlite.exec(d1SessionSchema());
	assert.deepEqual(await fill(d1Sessions(() => db)), wanted);

	const redis = new Map();
	const realFetch = globalThis.fetch;
	globalThis.fetch = async (_url, init) => {
		const [command, ...args] = JSON.parse(init.body);
		if (command === 'SET') return Response.json({ result: redis.set(args[0], args[1]) && 'OK' });
		assert.equal(command, 'SCAN');
		assert.equal(args[2], `app:${prefix}*`);
		return Response.json({ result: ['0', [...redis.keys()].filter((k) => k.startsWith(`app:${prefix}`))] });
	};
	try {
		assert.deepEqual(
			await fill(upstashRedis({ url: 'https://redis.example.com', token: 'TEST-ONLY', prefix: 'app:' })),
			wanted
		);
	} finally {
		globalThis.fetch = realFetch;
	}
});

test('on the D1 store two instances refresh a delegated session once, under its own row', async () => {
	const t = nodeRuntime();
	const first = await d1Store();
	const second = await d1Store(undefined, first.db);
	const states = memoryStore();
	const make = (sessions) =>
		createAtprotoAuth({ cookieSecret: secret, sessions, states, delegated: { scope: ['atproto', WRITE] } });
	const ctx = { t, sessions: first, states, auth: make(first) };
	const other = make(second);
	await signIn(ctx, ALICE);
	await link(ctx);
	assert.deepEqual([...first.data.keys()].sort(), [ALICE, key(ALICE)].sort());
	assert.deepEqual(await ctx.auth.delegated.list(), [GROUP]);

	first.data.get(key(ALICE)).tokenSet.expires_at = Date.now() - 1000;
	const slow = t.fetch;
	t.fetch = async (...args) => {
		const response = await slow(...args);
		if (t.requests.at(-1)?.body.get('grant_type') === 'refresh_token')
			await new Promise((resolve) => setTimeout(resolve, 50));
		return response;
	};
	const [a, b] = await Promise.all([ctx.auth.delegated.restore(GROUP), other.delegated.restore(GROUP)]);
	assert.equal(a.did, GROUP);
	assert.equal(b.did, GROUP);
	assert.equal(t.requests.filter((r) => r.body.get('grant_type') === 'refresh_token').length, 1);
	assert.equal(first.leaseOf(key(ALICE)), undefined, 'the lock is released');
	assert.equal(first.leaseOf(GROUP), undefined, 'and was never taken under the account itself');
	assert.equal(first.row(GROUP), undefined);
});
