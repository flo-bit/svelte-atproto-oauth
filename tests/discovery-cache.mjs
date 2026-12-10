import './support/register.mjs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { nodeRuntime, memoryStore, event, DID, OTHER_DID } from './support/runtime.mjs';
import { pdsRules } from './support/pds-rules.mjs';

const { createAtprotoAuth } = await import('../src/server/index.ts');
const { resolveConfig } = await import('../src/server/config.ts');
const { createAtprotoNetwork } = await import('../src/network/index.ts');
const secret = 'TEST-ONLY-cookie-secret';

/** One auth instance with a signed-in browser; counts metadata fetches. */
async function setup(extra = {}) {
	const t = nodeRuntime();
	const pds = pdsRules(t);
	const fetched = [];
	const transport = t.fetch;
	t.fetch = async (url, init) => {
		const request = url instanceof Request ? url : new Request(url, init);
		const { pathname } = new URL(request.url);
		if (pathname.startsWith('/.well-known/oauth-')) fetched.push(pathname);
		return transport(request);
	};
	const states = memoryStore();
	const auth = createAtprotoAuth({ cookieSecret: secret, sessions: memoryStore(), states, ...extra });
	const ctx = { t, pds, auth, states, fetched };
	ctx.browser = await signIn(ctx, DID);
	return ctx;
}

/** Signs a new browser in as `did`, through `auth`. */
async function signIn(ctx, did, auth = ctx.auth) {
	const browser = event('/');
	ctx.t.event = browser;
	ctx.t.did = did;
	await auth.api.startLogin({ handle: 'test.example.com' });
	const state = [...ctx.states.data.keys()].at(-1);
	ctx.t.tokens.set(state, { scope: 'atproto', did });
	browser.url = new URL(`https://client.example.com/oauth/callback?state=${state}&code=${state}&iss=https://as.example.com`);
	await auth.handlers.callback(browser).catch((e) => assert.equal(e.location, '/'));
	return browser;
}

/** Counts from here on. */
const mark = (ctx) => ({ fetched: ctx.fetched.length, challenges: ctx.pds.stats.nonceChallenges });

/** A new request from `browser`, through `auth.handle`, that calls the person's PDS. */
async function request(ctx, { browser = ctx.browser, auth = ctx.auth, did = DID } = {}) {
	const e = { ...event('/'), cookies: browser.cookies };
	ctx.t.event = e;
	await auth.handle({ event: e, resolve: () => new Response('app') });
	assert.equal(e.locals.did, did);
	assert.equal((await e.locals.session.handle('/xrpc/app.example.ping')).status, 200);
}

test('restored sessions of one auth instance share server metadata and DPoP nonces', async () => {
	const ctx = await setup();
	await request(ctx);
	const before = mark(ctx);
	assert.ok(before.fetched > 0 && before.challenges > 0, 'the first round did fetch and was challenged');
	for (let i = 0; i < 3; i++) await request(ctx);
	assert.deepEqual(mark(ctx), before, 'no metadata fetched again, no use_dpop_nonce after the first');
});

test('another person on the same instance starts on the warm caches', async () => {
	const ctx = await setup();
	await request(ctx);
	const before = mark(ctx);
	// The code exchange checks the issuer against fresh metadata on purpose (SDK `verifyIssuer`).
	const other = await signIn(ctx, OTHER_DID);
	assert.equal(ctx.pds.stats.nonceChallenges, before.challenges, 'the token request knew the nonce');
	const signedIn = mark(ctx);
	await request(ctx, { browser: other, did: OTHER_DID });
	assert.deepEqual(mark(ctx), signedIn);
});

test('api.restoreSession uses the same caches', async () => {
	const ctx = await setup();
	await request(ctx);
	const before = mark(ctx);
	assert.ok(before.fetched > 0 && before.challenges > 0);
	const restored = await ctx.auth.api.restoreSession(DID);
	assert.equal((await restored.session.handle('/xrpc/app.example.ping')).status, 200);
	assert.deepEqual(mark(ctx), before);
});

test('a forced refresh fetches the metadata again', async () => {
	const ctx = await setup();
	await request(ctx);
	const { fetched } = mark(ctx);
	await ctx.auth.api.restoreSession(DID, { refresh: true });
	assert.ok(ctx.fetched.slice(fetched).includes('/.well-known/oauth-authorization-server'));
});

test('two auth instances share neither metadata nor nonces', async () => {
	const ctx = await setup();
	await request(ctx);
	const before = mark(ctx);
	const other = createAtprotoAuth({ cookieSecret: secret, sessions: memoryStore(), states: ctx.states });
	const browser = await signIn(ctx, OTHER_DID, other);
	assert.ok(ctx.fetched.length > before.fetched, 'metadata fetched again');
	assert.ok(ctx.pds.stats.nonceChallenges > before.challenges, 'challenged for its own nonce');
	const warm = mark(ctx);
	await request(ctx, { browser, auth: other, did: OTHER_DID });
	assert.ok(ctx.pds.stats.nonceChallenges > warm.challenges, 'its first PDS request is challenged too');
});

test('delegated sessions share the caches on the same network, and not on another', () => {
	const base = { cookieSecret: secret, delegated: { scope: 'atproto' } };
	const plain = resolveConfig(base);
	assert.equal(plain.delegated.discovery, plain.discovery);
	const network = createAtprotoNetwork({ mode: 'production' });
	const same = resolveConfig({ ...base, network, delegated: { scope: 'atproto', network } });
	assert.equal(same.delegated.discovery, same.discovery);
	const sandbox = createAtprotoNetwork({
		mode: 'isolated', namespace: 'sandbox', doh: 'https://pds.example.com/dns-query', plc: 'https://pds.example.com',
		allowedOrigins: ['https://pds.example.com']
	});
	for (const config of [
		resolveConfig({ ...base, delegated: { scope: 'atproto', network: sandbox } }),
		resolveConfig({ ...base, network, delegated: { scope: 'atproto', network: sandbox } })
	]) {
		assert.notEqual(config.delegated.discovery, config.discovery);
		for (const name of ['asMetadata', 'prMetadata', 'dpopNonces'])
			assert.notEqual(config.delegated.discovery[name], config.discovery[name]);
	}
	// Each auth instance has its own.
	assert.notEqual(resolveConfig(base).discovery, plain.discovery);
});
