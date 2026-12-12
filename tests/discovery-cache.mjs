import './support/register.mjs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { nodeRuntime, memoryStore, event, DID, OTHER_DID } from './support/runtime.mjs';
import { fakeD1 } from './support/d1.mjs';
import { pdsRules } from './support/pds-rules.mjs';

const { createAtprotoAuth } = await import('../src/server/index.ts');
const { resolveConfig } = await import('../src/server/config.ts');
const { createAtprotoNetwork } = await import('../src/network/index.ts');
const { cloudflareD1IssuerMetadata, d1IssuerMetadataSchema } = await import('../src/server/stores/cloudflare.ts');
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

function database() {
	const db = fakeD1();
	db.sqlite.exec(d1IssuerMetadataSchema());
	return db;
}

const issuer = 'https://as.example.com';
const issuerRequests = (ctx) => ctx.fetched.filter((path) => path === '/.well-known/oauth-authorization-server').length;
const row = (db) => db.sqlite.prepare('SELECT * FROM oauth_issuer_metadata').get();

async function shared() {
	const db = database();
	const config = {
		cookieSecret: secret, sessions: memoryStore(),
		issuerMetadataCache: cloudflareD1IssuerMetadata(db, { namespace: 'one' })
	};
	const ctx = await setup(config);
	return { db, config, ctx, cold: () => createAtprotoAuth(config) };
}

test('a cold signed-in request shares only public issuer metadata; force still hits the network', async () => {
	const { db, config, ctx, cold } = await shared();
	const before = issuerRequests(ctx);
	assert.ok(before > 0);
	assert.equal(JSON.parse(row(db).metadata).issuer, issuer);
	const auth = cold();
	const challenges = mark(ctx).challenges;
	await request(ctx, { auth });
	assert.ok(mark(ctx).challenges > challenges, 'no persisted nonce');
	const calls = db.queries.length;
	await request(ctx, { auth });
	assert.equal(db.queries.length, calls, 'memory front');
	assert.equal(issuerRequests(ctx), before);
	await cold().api.restoreSession(DID, { refresh: true });
	assert.ok(issuerRequests(ctx) > before);
	await config.sessions.delete(DID);
	assert.equal(await cold().api.restoreSession(DID), null, 'a cache hit cannot stand in for a login');
});

test('corrupt, mismatched, invalid, oversized, future and expired entries miss; outages are optional', async () => {
	const { db, ctx, cold } = await shared();
	const { metadata } = row(db);
	const doc = JSON.parse(metadata);
	for (const [body, time] of [
		['{'], [JSON.stringify({ ...doc, issuer: issuer + '/' })],
		[JSON.stringify({ ...doc, token_endpoint: null })], [metadata + ' '.repeat(8192)],
		[metadata, Date.now() + 60_000], [metadata, Date.now() - 120_000]
	]) {
		db.sqlite.prepare('UPDATE oauth_issuer_metadata SET metadata = ?, fetched_at = ?').run(body, time ?? Date.now());
		const before = issuerRequests(ctx);
		await request(ctx, { auth: cold() });
		assert.equal(issuerRequests(ctx), before + 1);
	}
	db.intercept = () => { throw new Error('offline'); };
	const before = issuerRequests(ctx);
	await request(ctx, { auth: cold() });
	assert.equal(issuerRequests(ctx), before + 1);
});

test('the memory front retains the original deadline, and different networks and apps miss', async (t) => {
	const { db, config } = await shared();
	const now = row(db).fetched_at;
	t.mock.timers.enable({ apis: ['Date'], now: now + 119_999 });
	const cache = resolveConfig(config).discovery.asMetadata;
	assert.equal((await cache.get(issuer)).issuer, issuer);
	t.mock.timers.tick(1);
	assert.equal(await cache.get(issuer), undefined);
	t.mock.timers.reset();
	for (const extra of [
		{ issuerMetadataCache: cloudflareD1IssuerMetadata(db, { namespace: 'two' }) },
		{ network: createAtprotoNetwork({ namespace: 'another', mode: 'production' }) }
	]) assert.equal(await resolveConfig({ ...config, ...extra }).discovery.asMetadata.get(issuer), undefined);
});

test('a late fetch cannot renew old data or replace a newer result', async (t) => {
	const { db, config } = await shared();
	const original = JSON.parse(row(db).metadata);
	const now = Date.now() - 10_000;
	await config.issuerMetadataCache.clear();
	t.mock.timers.enable({ apis: ['Date'], now });
	const slow = resolveConfig(config).discovery.asMetadata;
	const fast = resolveConfig(config).discovery.asMetadata;
	assert.equal(await slow.get(issuer), undefined);
	t.mock.timers.tick(100);
	assert.equal(await fast.get(issuer), undefined);
	await fast.set(issuer, { ...original, token_endpoint: issuer + '/new', extra: 'ignored extension' });
	t.mock.timers.tick(100);
	await slow.set(issuer, original);
	const stored = row(db);
	assert.equal(stored.fetched_at, now + 100);
	assert.equal(JSON.parse(stored.metadata).token_endpoint, issuer + '/new');
	assert.equal(JSON.parse(stored.metadata).extra, undefined);
	await slow.get(issuer);
	t.mock.timers.tick(120_000);
	await slow.set(issuer, original);
	assert.equal(row(db).fetched_at, stored.fetched_at, 'an expired fetch is discarded');
});

test('D1 bounds rows and bytes and refuses older writers', async () => {
	const db = database();
	const cache = cloudflareD1IssuerMetadata(db, { namespace: 'app' });
	const entry = { metadata: '{}', fetchedAt: Date.now() - 1000 };
	await cache.set('large', { ...entry, metadata: 'é'.repeat(4097) });
	await cache.set('k'.repeat(2049), entry);
	assert.equal(row(db), undefined);
	for (let i = 0; i <= 500; i++) await cache.set(String(i), { ...entry, fetchedAt: entry.fetchedAt + i });
	assert.equal(db.sqlite.prepare('SELECT count(*) AS n FROM oauth_issuer_metadata').get().n, 500);
	assert.equal(await cache.get('0'), undefined);
	await cache.set('500', { ...entry, metadata: 'older' });
	assert.equal((await cache.get('500')).metadata, '{}');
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
