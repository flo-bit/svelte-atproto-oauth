import './support/register.mjs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { nodeRuntime, memoryStore, event, DID } from './support/runtime.mjs';
import { pdsRules } from './support/pds-rules.mjs';

const { createAtprotoAuth } = await import('../src/server/index.ts');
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
	await auth.api.startLogin({ handle: 'test.example.com' });
	const state = [...states.data.keys()].at(-1);
	t.tokens.set(state, { scope: 'atproto', did: DID });
	const browser = t.event;
	browser.url = new URL(`https://client.example.com/oauth/callback?state=${state}&code=${state}&iss=https://as.example.com`);
	await auth.handlers.callback(browser).catch((e) => assert.equal(e.location, '/'));
	return { t, pds, auth, fetched, browser };
}

/** A new request from the signed-in browser, through `handle`, that calls the person's PDS. */
async function request(ctx) {
	const e = { ...event('/'), cookies: ctx.browser.cookies };
	ctx.t.event = e;
	await ctx.auth.handle({ event: e, resolve: () => new Response('app') });
	assert.equal(e.locals.did, DID);
	assert.equal((await e.locals.session.handle('/xrpc/app.example.ping')).status, 200);
}

test('restored sessions of one auth instance share server metadata and DPoP nonces', async () => {
	const ctx = await setup();
	await request(ctx);
	const fetched = ctx.fetched.length, challenges = ctx.pds.stats.nonceChallenges;
	for (let i = 0; i < 3; i++) await request(ctx);
	assert.equal(ctx.fetched.length, fetched, 'no metadata fetched again');
	assert.equal(ctx.pds.stats.nonceChallenges, challenges, 'no use_dpop_nonce after the first');
});

test('api.restoreSession uses the same caches', async () => {
	const ctx = await setup();
	await request(ctx);
	const fetched = ctx.fetched.length, challenges = ctx.pds.stats.nonceChallenges;
	const restored = await ctx.auth.api.restoreSession(DID);
	assert.equal((await restored.session.handle('/xrpc/app.example.ping')).status, 200);
	assert.equal(ctx.fetched.length, fetched);
	assert.equal(ctx.pds.stats.nonceChallenges, challenges);
});

test('a forced refresh fetches the metadata again', async () => {
	const ctx = await setup();
	await request(ctx);
	const fetched = ctx.fetched.length;
	await ctx.auth.api.restoreSession(DID, { refresh: true });
	assert.ok(ctx.fetched.includes('/.well-known/oauth-authorization-server'));
	assert.ok(ctx.fetched.length > fetched);
});

test('two auth instances do not share caches', async () => {
	const ctx = await setup();
	await request(ctx);
	const fetched = ctx.fetched.length;
	const other = createAtprotoAuth({ cookieSecret: secret, sessions: memoryStore(), states: memoryStore() });
	await other.api.startLogin({ handle: 'test.example.com' });
	assert.ok(ctx.fetched.length > fetched);
});
