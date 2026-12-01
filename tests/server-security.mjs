import './support/register.mjs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { nodeRuntime, sessionStore, durableMode, memoryStore, event, DID, OTHER_DID, POST } from './support/runtime.mjs';

const { createAtprotoAuth } = await import('../src/server/index.ts');
const { resolveConfig } = await import('../src/server/config.ts');
const { restoreSession } = await import('../src/server/session.ts');
const { getSignedCookie, setSignedCookie } = await import('../src/server/cookie.ts');
const { readSessionCookie } = await import('../src/server/session-cookie.ts');
const { flowCookieName } = await import('../src/server/flow-cookie.ts');
const secret = 'TEST-ONLY-cookie-secret';

async function setup() {
	const t = nodeRuntime();
	const sessions = await sessionStore(), states = memoryStore();
	const input = { cookieSecret: secret, sessions, states,
		scope: ['atproto', POST], signupPDS: 'https://pds.example.com' };
	const config = resolveConfig(input);
	const auth = createAtprotoAuth(input);
	return { t, sessions, states, config, auth };
}
async function begin(ctx, options = {}) {
	await ctx.auth.api.startLogin({ handle: 'test.example.com', scope: 'atproto', ...options });
	const id = [...ctx.states.data.keys()].at(-1);
	ctx.t.tokens.set(id, { scope: 'atproto', did: ctx.t.did });
	return id;
}
async function finish(ctx, id, browser = ctx.t.event, error) {
	browser.url = new URL(`/oauth/callback?state=${id}&iss=https://as.example.com&${error ? `error=${error}` : `code=${id}`}`, browser.url);
	try {
		await ctx.auth.handlers.callback(browser);
		assert.fail('Expected redirect');
	} catch (e) {
		assert.equal(e.status, 303, e.message);
		return e.location;
	}
}
async function login(ctx) {
	assert.equal(await finish(ctx, await begin(ctx)), '/');
	const restored = await restoreSession(ctx.t.event, ctx.config);
	Object.assign(ctx.t.event.locals, restored);
	assert.equal(restored.did, ctx.t.did);
	return ctx.t.event.cookies.get('did');
}
function tokenExchanges(ctx) {
	return ctx.t.requests.filter((r) => r.path === '/token' && r.body.get('grant_type') === 'authorization_code').length;
}

for (const error of [undefined, 'access_denied']) {
	test(`a valid callback URL cannot sign in another browser (${error ?? 'success'})`, async () => {
		const ctx = await setup();
		const id = await begin(ctx, { returnTo: '/attacker-selected' });
		const victim = event();
		assert.equal(await finish(ctx, id, victim, error), '/?error=auth_failed');
		assert.equal(victim.cookies.get('did'), undefined);
		assert.equal(ctx.states.data.has(id), true, 'foreign requests must not consume legitimate state');
		assert.equal(tokenExchanges(ctx), 0);
		assert.equal(await finish(ctx, id), '/attacker-selected');
		assert.equal(tokenExchanges(ctx), 1);
	});
}

test('a foreign callback cannot replace an already signed-in victim', async () => {
	const ctx = await setup();
	ctx.t.did = OTHER_DID;
	const victimCookie = await login(ctx);
	const victim = event();
	victim.cookies.set('did', victimCookie);
	const victimSession = ctx.sessions.data.get(OTHER_DID);
	ctx.t.event = event(); // attacker starts in a separate browser
	ctx.t.did = DID;
	const id = await begin(ctx);
	assert.equal(await finish(ctx, id, victim), '/?error=auth_failed');
	assert.equal(victim.cookies.get('did'), victimCookie);
	assert.equal(ctx.sessions.data.get(OTHER_DID), victimSession);
	assert.equal(ctx.sessions.data.has(DID), false);
});

for (const corruption of ['missing', 'wrong', 'other-flow', 'expired-state', 'legacy']) {
	test(`callback rejects ${corruption} browser binding before exchanging tokens`, async () => {
		const ctx = await setup();
		const id = await begin(ctx);
		const name = flowCookieName(id, ctx.config.dev);
		if (corruption === 'missing') ctx.t.event.cookies.delete(name);
		if (corruption === 'wrong') ctx.t.event.cookies.set(name, 'a'.repeat(64));
		if (corruption === 'other-flow') {
			const other = await begin(ctx);
			ctx.t.event.cookies.set(name, ctx.t.event.cookies.get(flowCookieName(other, ctx.config.dev)));
		}
		if (corruption === 'expired-state') ctx.states.data.get(id).expiresAt = Date.now() - 1;
		if (corruption === 'legacy') delete ctx.states.data.get(id).userState.browserBindingHash;
		assert.equal(await finish(ctx, id), '/?error=auth_failed');
		assert.equal(tokenExchanges(ctx), 0);
		assert.equal(ctx.sessions.data.size, 0);
	});
}

test('binding secrets stay out of OAuth state and URLs; callbacks clean up only their own cookie', async () => {
	const ctx = await setup();
	const first = await begin(ctx);
	const name = flowCookieName(first, ctx.config.dev);
	const binding = ctx.t.event.cookies.get(name);
	assert.match(binding, /^[a-f0-9]{64}$/);
	assert.ok(!JSON.stringify([...ctx.states.data.values()]).includes(binding));
	assert.ok(!JSON.stringify(ctx.t.requests.map((r) => r.body.toString())).includes(binding));
	const second = await begin(ctx);
	assert.equal(await finish(ctx, first), '/');
	assert.equal(ctx.t.event.cookies.get(name), undefined);
	assert.ok(ctx.t.event.cookies.get(flowCookieName(second, ctx.config.dev)));
});

test('signup is browser-bound too', async () => {
	const ctx = await setup();
	const id = await begin(ctx, { signup: true });
	assert.equal(await finish(ctx, id, event()), '/?error=auth_failed');
	assert.equal(await finish(ctx, id), '/');
});

test('cookie naming rejects unchecked input and uses __Host- in production', () => {
	assert.match(flowCookieName('valid_-123', false), /^__Host-/);
	for (const state of ['', '../bad', 'bad; Path=/', 'a'.repeat(129)])
		assert.equal(flowCookieName(state, false), null);
});

test('copied session cookies do not revive after logout and a new login', async () => {
	const ctx = await setup();
	const stolen = await login(ctx);
	const oldIdentity = await readSessionCookie(ctx.t.event.cookies, ctx.config);
	await ctx.auth.api.logout();
	const attacker = event();
	attacker.cookies.set('did', stolen);
	assert.equal((await restoreSession(attacker, ctx.config)).did, null);
	const fresh = await login(ctx);
	const freshIdentity = await readSessionCookie(ctx.t.event.cookies, ctx.config);
	assert.notEqual(freshIdentity.sessionId, oldIdentity.sessionId);
	attacker.cookies.set('did', stolen);
	assert.equal((await restoreSession(attacker, ctx.config)).did, null);
	assert.equal(ctx.t.event.cookies.get('did'), fresh);
	assert.equal((await restoreSession(ctx.t.event, ctx.config)).did, DID);
});

test('new login invalidates the previous cookie even without explicit logout', async () => {
	const ctx = await setup();
	const stolen = await login(ctx);
	await login(ctx);
	const attacker = event();
	attacker.cookies.set('did', stolen);
	assert.equal((await restoreSession(attacker, ctx.config)).did, null);
});

test('a stale cookie cannot log out a replacement session or request an upgrade', async () => {
	const ctx = await setup();
	const stolen = await login(ctx);
	await login(ctx);
	const replacementBrowser = ctx.t.event;
	const replacement = ctx.sessions.data.get(DID);
	ctx.t.event = event();
	ctx.t.event.cookies.set('did', stolen);
	await assert.rejects(ctx.auth.api.startLogin(), (error) => error.status === 400);
	await assert.rejects(ctx.auth.api.requestPermissions({ scope: POST }), (error) => error.status === 401);
	const revocations = ctx.t.requests.filter((r) => r.path === '/revoke').length;
	await ctx.auth.api.logout();
	assert.equal(ctx.sessions.data.get(DID), replacement);
	assert.equal(ctx.t.requests.filter((r) => r.path === '/revoke').length, revocations);
	assert.equal((await restoreSession(replacementBrowser, ctx.config)).did, DID);
});

test('a restored SDK session remains generation-bound on subsequent token reads', async () => {
	const ctx = await setup();
	await login(ctx);
	const oldSession = ctx.t.event.locals.session;
	await login(ctx);
	const replacement = ctx.sessions.data.get(DID);
	await assert.rejects(oldSession.getTokenInfo());
	assert.equal(ctx.sessions.data.get(DID), replacement, 'stale SDK cleanup must not delete the new login');
});

for (const kind of ['legacy', 'expired', 'tampered', 'missing-generation']) {
	test(`${kind} session cookies cannot restore or revoke a stored session`, async () => {
		const ctx = await setup();
		await login(ctx);
		const browser = ctx.t.event;
		const stored = ctx.sessions.data.get(DID);
		if (kind === 'legacy') await setSignedCookie(browser.cookies, 'did', DID, secret, { path: '/' });
		if (kind === 'expired') {
			const payload = JSON.parse(await getSignedCookie(browser.cookies, 'did', secret));
			payload.expiresAt = Date.now() - 1;
			await setSignedCookie(browser.cookies, 'did', JSON.stringify(payload), secret, { path: '/' });
		}
		if (kind === 'tampered') browser.cookies.set('did', browser.cookies.get('did') + 'x');
		if (kind === 'missing-generation') delete stored.svelteAtprotoSessionId;
		const rejected = browser.cookies.get('did');
		assert.equal((await restoreSession(browser, ctx.config)).did, null);
		assert.equal(browser.cookies.get('did'), undefined);
		browser.cookies.set('did', rejected);
		await ctx.auth.api.logout();
		assert.equal(ctx.sessions.data.get(DID), stored);
	});
}

test('storage outages fail closed without destroying a valid cookie or session', { skip: durableMode && 'replaces store methods; see tests/durable-sessions.mjs' }, async () => {
	const ctx = await setup();
	const cookie = await login(ctx);
	const get = ctx.sessions.get;
	ctx.sessions.get = async () => { throw new Error('TEST storage unavailable'); };
	assert.equal((await restoreSession(ctx.t.event, ctx.config)).did, null);
	assert.equal(ctx.t.event.cookies.get('did'), cookie);
	ctx.sessions.get = get;
	assert.equal((await restoreSession(ctx.t.event, ctx.config)).did, DID);
});

test('stale eventually-consistent generation read after re-login preserves the fresh cookie', async () => {
	const ctx = await setup();
	await login(ctx);
	const oldRecord = structuredClone(ctx.sessions.data.get(DID));
	const freshCookie = await login(ctx);
	const freshRecord = structuredClone(ctx.sessions.data.get(DID));
	assert.notEqual(oldRecord.svelteAtprotoSessionId, freshRecord.svelteAtprotoSessionId);

	// Simulate an edge pop returning the previous generation briefly after re-login.
	ctx.sessions.data.set(DID, oldRecord);
	assert.equal((await restoreSession(ctx.t.event, ctx.config)).did, null);
	assert.equal(
		ctx.t.event.cookies.get('did'),
		freshCookie,
		'fresh cookie must survive a stale generation read'
	);

	// Once storage converges to the new generation, the same cookie restores cleanly.
	ctx.sessions.data.set(DID, freshRecord);
	assert.equal((await restoreSession(ctx.t.event, ctx.config)).did, DID);
});

test('repeated login starts prune oldest flow cookies past the cap', async () => {
	const ctx = await setup();
	const started = [];
	for (let i = 0; i < 7; i++) {
		started.push(await begin(ctx));
	}
	const remaining = ctx.t.event.cookies
		.getAll()
		.map((c) => c.name)
		.filter((n) => n.startsWith('atproto_oauth_'));
	assert.equal(remaining.length, 5);
	for (const stale of started.slice(0, 2)) {
		assert.equal(ctx.t.event.cookies.get(flowCookieName(stale, ctx.config.dev)), undefined);
	}
	for (const active of started.slice(2)) {
		assert.ok(ctx.t.event.cookies.get(flowCookieName(active, ctx.config.dev)));
	}
	// Newest flow still completes cleanly.
	assert.equal(await finish(ctx, started.at(-1)), '/');
});
