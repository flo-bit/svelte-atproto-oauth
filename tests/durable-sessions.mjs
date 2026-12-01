import './support/register.mjs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { nodeRuntime, memoryStore, durableStore, event, DID, OTHER_DID, POST } from './support/runtime.mjs';
import { pdsRules, isolateLock } from './support/pds-rules.mjs';

const { createAtprotoAuth, SessionLockError, referenceGrantLifetimes } = await import('../src/server/index.ts');
const { resolveConfig } = await import('../src/server/config.ts');
const { restoreSession } = await import('../src/server/session.ts');
const { durableSessions } = await import('../src/server/stores/durable.ts');
const { OAuthSessionStore } = await import('../src/cloudflare/session-object.ts');
const { SESSION_COORDINATOR } = await import('../src/server/session-lock.ts');
const secret = 'TEST-ONLY-cookie-secret';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const settle = (promise) => promise.then((value) => ({ value }), (error) => ({ error }));
const SESSION = (n, expires = Date.now() + 3600_000) => ({ tokenSet: { sub: DID, refresh_token: `TEST-ONLY-r${n}`, expires_at: expires } });

function object() {
	const values = new Map();
	const storage = {
		values, fail: false, alarmAt: undefined,
		async get(k) { if (this.fail) throw new Error('TEST storage down'); return structuredClone(values.get(k)); },
		async put(k, v) { if (this.fail) throw new Error('TEST storage down'); values.set(k, structuredClone(v)); },
		async delete(k) { return values.delete(k); },
		async deleteAll() { values.clear(); },
		async setAlarm(at) { this.alarmAt = at; }
	};
	const create = () => new OAuthSessionStore({ storage });
	let instance = create();
	const call = async (message) =>
		(await instance.fetch(new Request('https://do.invalid/', { method: 'POST', body: JSON.stringify(message) }))).json();
	return { storage, call, restart: () => (instance = create()), alarm: () => instance.alarm() };
}

test('object: a lease is needed to write, and only one is granted at a time', async () => {
	const o = object();
	assert.deepEqual(await o.call({ op: 'read' }), {});
	assert.deepEqual(await o.call({ op: 'write', lease: 'nobody', session: SESSION(1) }), { error: 'lease_lost' });
	assert.equal((await o.call({ op: 'acquire', lease: 'a' })).status, 'granted');
	assert.deepEqual(await o.call({ op: 'acquire', lease: 'b', waitMs: 0 }), { status: 'busy' });
	assert.deepEqual(await o.call({ op: 'write', lease: 'b', session: SESSION(2) }), { error: 'lease_lost' });
	assert.deepEqual(await o.call({ op: 'write', lease: 'a', session: SESSION(1) }), { ok: true });
	assert.equal((await o.call({ op: 'read' })).session.tokenSet.refresh_token, 'TEST-ONLY-r1');
	// The write ended the lease.
	assert.equal((await o.call({ op: 'acquire', lease: 'b', waitMs: 0 })).status, 'granted');
});

test('object: a waiter gets the lock on release and sees the committed session', async () => {
	const o = object();
	await o.call({ op: 'acquire', lease: 'a' });
	const waiting = o.call({ op: 'acquire', lease: 'b', waitMs: 2000 });
	await sleep(20);
	await o.call({ op: 'write', lease: 'a', session: SESSION(7) });
	const granted = await waiting;
	assert.equal(granted.status, 'granted');
	assert.equal(granted.session.tokenSet.refresh_token, 'TEST-ONLY-r7');
});

test('object: waiting is bounded', async () => {
	const o = object();
	await o.call({ op: 'acquire', lease: 'a' });
	const started = Date.now();
	assert.deepEqual(await o.call({ op: 'acquire', lease: 'b', waitMs: 150 }), { status: 'busy' });
	assert.ok(Date.now() - started >= 140 && Date.now() - started < 1500);
});

test('object: a crashed holder is taken over after its lease, and is fenced out if it comes back', async () => {
	const o = object();
	await o.call({ op: 'acquire', lease: 'crashed', leaseMs: 100 });
	const next = await o.call({ op: 'acquire', lease: 'successor', waitMs: 2000 });
	assert.equal(next.status, 'granted');
	assert.deepEqual(await o.call({ op: 'write', lease: 'crashed', session: SESSION('stale') }), { error: 'lease_lost' });
	assert.deepEqual(await o.call({ op: 'remove', lease: 'crashed' }), { error: 'lease_lost' });
	await o.call({ op: 'write', lease: 'successor', session: SESSION('good') });
	assert.equal((await o.call({ op: 'read' })).session.tokenSet.refresh_token, 'TEST-ONLY-rgood');
	// Even after the successor finished, the old lease stays dead.
	assert.deepEqual(await o.call({ op: 'write', lease: 'crashed', session: SESSION('stale') }), { error: 'lease_lost' });
});

test('object: a late holder that was not replaced can still commit', async () => {
	const o = object();
	await o.call({ op: 'acquire', lease: 'slow', leaseMs: 100 });
	await sleep(150);
	assert.deepEqual(await o.call({ op: 'write', lease: 'slow', session: SESSION(3) }), { ok: true });
});

test('object: the lease survives a restart of the object', async () => {
	const o = object();
	await o.call({ op: 'acquire', lease: 'a' });
	o.restart();
	assert.deepEqual(await o.call({ op: 'acquire', lease: 'b', waitMs: 0 }), { status: 'busy' });
	assert.deepEqual(await o.call({ op: 'write', lease: 'a', session: SESSION(1) }), { ok: true });
	o.restart();
	assert.equal((await o.call({ op: 'read' })).session.tokenSet.refresh_token, 'TEST-ONLY-r1');
});

test('object: repeated messages are harmless', async () => {
	const o = object();
	assert.equal((await o.call({ op: 'acquire', lease: 'a' })).status, 'granted');
	assert.equal((await o.call({ op: 'acquire', lease: 'a', waitMs: 0 })).status, 'granted', 'same lease, not a deadlock');
	await o.call({ op: 'write', lease: 'a', session: SESSION(1) });
	assert.deepEqual(await o.call({ op: 'write', lease: 'a', session: SESSION(1) }), { ok: true });
	await o.call({ op: 'acquire', lease: 'b' });
	// A late repetition of the committed write is acknowledged but writes nothing, and does not
	// end the lease that is held now.
	assert.deepEqual(await o.call({ op: 'write', lease: 'a', session: SESSION('old') }), { ok: true });
	assert.equal((await o.call({ op: 'read' })).session.tokenSet.refresh_token, 'TEST-ONLY-r1');
	assert.deepEqual(await o.call({ op: 'acquire', lease: 'c', waitMs: 0 }), { status: 'busy' });
	assert.deepEqual(await o.call({ op: 'release', lease: 'b' }), { ok: true });
	assert.deepEqual(await o.call({ op: 'release', lease: 'b' }), { ok: true });
});

test('object: a fresh token needs no lock; an expiring one does', async () => {
	const o = object();
	assert.deepEqual(await o.call({ op: 'acquire', lease: 'x', unlessFreshFor: 45000 }), { status: 'current' });
	await o.call({ op: 'acquire', lease: 'a' });
	await o.call({ op: 'write', lease: 'a', session: SESSION(1) });
	assert.equal((await o.call({ op: 'acquire', lease: 'b', unlessFreshFor: 45000 })).status, 'current');
	await o.call({ op: 'acquire', lease: 'c' });
	await o.call({ op: 'write', lease: 'c', session: SESSION(2, Date.now() + 1000) });
	assert.equal((await o.call({ op: 'acquire', lease: 'd', unlessFreshFor: 45000 })).status, 'granted');
});

test('object: storage failures are reported without details and do not leave false state', async () => {
	const o = object();
	await o.call({ op: 'acquire', lease: 'a' });
	o.storage.fail = true;
	assert.deepEqual(await o.call({ op: 'write', lease: 'a', session: SESSION(1) }), { error: 'storage_failed' });
	o.storage.fail = false;
	assert.deepEqual(await o.call({ op: 'read' }), {}, 'an unsaved write is not served from memory');
	assert.deepEqual(await o.call({ op: 'write', lease: 'a', session: SESSION(1) }), { ok: true });
	assert.deepEqual(await o.call({ op: 'bogus', lease: 'a' }), { error: 'bad_request' });
});

test('object: unused sessions and empty objects are removed by the alarm', async () => {
	const o = object();
	await o.call({ op: 'acquire', lease: 'a' });
	assert.ok(o.storage.alarmAt < Date.now() + 2 * 86400_000, 'an object without a session is cleaned up soon');
	await o.call({ op: 'write', lease: 'a', session: SESSION(1) });
	assert.ok(o.storage.alarmAt > Date.now() + 399 * 86400_000);
	await o.alarm();
	assert.ok((await o.call({ op: 'read' })).session, 'not due yet');
	o.storage.values.get('state').writtenAt = Date.now() - 401 * 86400_000;
	o.restart();
	await o.alarm();
	assert.equal(o.storage.values.size, 0);
});

// ---- the library on top of it ----

async function setup({ delay = 0, scope = ['atproto', POST], store = {} } = {}) {
	const t = nodeRuntime();
	const pds = pdsRules(t, { delay });
	const first = await durableStore();
	const second = durableSessions(() => first.namespace, store);
	const states = memoryStore();
	const input = (sessions) => ({ cookieSecret: secret, scope, sessions, states, requestLock: isolateLock() });
	const a = createAtprotoAuth(input(first)), b = createAtprotoAuth(input(second));
	const ctx = { t, pds, sessions: first, second, states, a, b, config: resolveConfig(input(first)), configB: resolveConfig(input(second)) };
	return ctx;
}
async function login(ctx, { did = DID, browser = ctx.t.event, grant = 'atproto' } = {}) {
	ctx.t.did = did;
	ctx.t.event = browser;
	await ctx.a.api.startLogin({ handle: 'test.example.com', scope: 'atproto' });
	const state = [...ctx.states.data.keys()].at(-1);
	ctx.t.tokens.set(state, { scope: grant, did });
	browser.url = new URL(`https://client.example.com/oauth/callback?state=${state}&code=${state}&iss=https://as.example.com`);
	await ctx.a.handlers.callback(browser).catch((e) => assert.equal(e.location, '/'));
	return browser;
}
const expire = (ctx, did = DID) => (ctx.sessions.data.get(did).tokenSet.expires_at = 0);

test('a guest request restores the host’s session while the host’s own requests refresh it', async () => {
	const ctx = await setup({ delay: 20 });
	const host = await login(ctx);
	expire(ctx);
	// Host requests go through the cookie on instance A; the invite runs on instance B without one.
	const [own1, invite1, own2, invite2] = await Promise.all([
		restoreSession(host, ctx.config), ctx.b.api.restoreSession(DID),
		restoreSession(host, ctx.config), ctx.b.api.restoreSession(DID)
	]);
	assert.equal(ctx.pds.stats.tokenRequests.length, 1);
	assert.equal(ctx.pds.stats.replays, 0);
	assert.equal(own1.did, DID);
	assert.equal(own2.did, DID);
	assert.equal(invite1.did, DID);
	const current = ctx.pds.current().access;
	for (const restored of [own1, own2, invite1, invite2])
		assert.equal((await restored.session.getTokenSet()).access_token, current);
	// The refresh done for the guest kept the host's login generation and request history.
	assert.equal((await restoreSession(host, ctx.config)).did, DID);
	assert.deepEqual(ctx.sessions.data.get(DID).svelteAtproto.requestedScope, ['atproto']);
});

test('restoreSession: null when there is no grant, and never another account’s session', async () => {
	const ctx = await setup();
	await login(ctx);
	assert.equal(await ctx.b.api.restoreSession(OTHER_DID), null);
	await assert.rejects(ctx.b.api.restoreSession('not-a-did'), TypeError);
	const restored = await ctx.b.api.restoreSession(DID);
	assert.equal(restored.session.did, DID);
	assert.ok(restored.client);
	// Revoked at the authorization server: reported as gone, and the stored session is removed.
	expire(ctx);
	ctx.pds.current().refresh = 'TEST-ONLY-rotated-elsewhere';
	assert.equal(await ctx.b.api.restoreSession(DID), null);
	assert.equal(ctx.sessions.data.has(DID), false);
});

test('restoreSession: a transient failure throws instead of reporting the grant as gone', async () => {
	const ctx = await setup();
	await login(ctx);
	expire(ctx);
	const transport = ctx.t.fetch;
	ctx.t.fetch = async (url, options) => {
		const request = url instanceof Request ? url : new Request(url, options);
		if (new URL(request.url).pathname === '/token') throw new Error('SCRIPTED NETWORK OUTAGE');
		return transport(request);
	};
	await assert.rejects(ctx.b.api.restoreSession(DID));
	assert.equal(ctx.sessions.data.has(DID), true);
	ctx.t.fetch = transport;
	assert.equal((await ctx.b.api.restoreSession(DID)).did, DID);
});

test('a busy lock fails the request as temporary: cookie and session are kept', async () => {
	const ctx = await setup({ store: { waitMs: 50 } });
	const host = await login(ctx);
	const cookie = host.cookies.get('did');
	expire(ctx);
	const held = await ctx.sessions[SESSION_COORDINATOR].begin(DID);
	await assert.rejects(ctx.b.api.restoreSession(DID), (e) => e instanceof SessionLockError && e.reason === 'busy');
	const warn = console.warn;
	console.warn = () => {};
	try {
		// Instance B has the short wait; the hook treats the busy lock like any transient failure.
		assert.equal((await restoreSession(host, ctx.configB)).did, null);
	} finally {
		console.warn = warn;
	}
	assert.equal(host.cookies.get('did'), cookie);
	assert.equal(ctx.pds.stats.tokenRequests.length, 0);
	await held.release();
	assert.equal((await restoreSession(host, ctx.configB)).did, DID);
});

test('a refresh whose lease was taken over cannot store its token over the successor’s', async () => {
	const ctx = await setup({ store: { leaseMs: 5000 } });
	await login(ctx);
	expire(ctx);
	const stale = await ctx.second[SESSION_COORDINATOR].begin(DID);
	const old = structuredClone(stale.session);
	// The holder stalls past its lease (forced here); another instance takes over and refreshes.
	ctx.sessions.leaseOf(DID).expiresAt = 0;
	assert.equal((await ctx.a.api.restoreSession(DID)).did, DID);
	const good = ctx.sessions.data.get(DID).tokenSet.refresh_token;
	await assert.rejects(stale.set({ ...old, tokenSet: { ...old.tokenSet, refresh_token: 'TEST-ONLY-stale' } }),
		(e) => e instanceof SessionLockError && e.reason === 'lease_lost');
	assert.equal(ctx.sessions.data.get(DID).tokenSet.refresh_token, good);
	assert.equal(ctx.pds.alive(), true);
});
test('a token request is cut off before its lease can be taken over', async () => {
	const ctx = await setup({ delay: 60_000, store: { leaseMs: 5000 } });
	await login(ctx);
	expire(ctx);
	const started = Date.now();
	await assert.rejects(ctx.b.api.restoreSession(DID));
	const elapsed = Date.now() - started;
	assert.ok(elapsed >= 2500 && elapsed < 4500, `aborted after ${elapsed} ms, inside the 5 s lease`);
	assert.equal(ctx.sessions.data.has(DID), true, 'a cut-off refresh is not treated as a revoked grant');
	assert.equal(ctx.sessions.leaseOf(DID), undefined, 'the lock was released');
});

test('logout and re-login behave as before, across instances', async () => {
	const ctx = await setup();
	const browser = await login(ctx);
	const oldCookie = browser.cookies.get('did');
	const other = await ctx.b.api.restoreSession(DID);
	// Logout on instance B.
	ctx.t.event = browser;
	assert.deepEqual(await ctx.b.api.logout(), { ok: true });
	assert.equal(ctx.sessions.data.has(DID), false);
	assert.equal(browser.cookies.get('did'), undefined);
	assert.ok(ctx.t.requests.some((r) => r.path === '/revoke'));
	// Seen immediately by the other instance, including through an SDK session it already held.
	assert.equal(await ctx.a.api.restoreSession(DID), null);
	await assert.rejects(other.session.getTokenInfo());
	// The old cookie does not come back with a new login.
	await login(ctx, { browser: event() });
	const replay = event();
	replay.cookies.set('did', oldCookie);
	assert.equal((await restoreSession(replay, ctx.config)).did, null);
	assert.equal(ctx.sessions.data.has(DID), true, 'a stale cookie must not delete the new login');
	assert.equal((await ctx.b.api.restoreSession(DID)).did, DID);
});

test('logout waits for a refresh in flight instead of racing it', async () => {
	const ctx = await setup({ delay: 80 });
	const browser = await login(ctx);
	expire(ctx);
	const refresh = settle(ctx.b.api.restoreSession(DID));
	await sleep(20);
	ctx.t.event = browser;
	await ctx.a.api.logout();
	await refresh;
	assert.equal(ctx.sessions.data.has(DID), false, 'the refreshed token was not written back after logout');
	assert.equal(ctx.pds.stats.replays, 0);
});

test('a login completes while that account’s session is locked by a refresh', async () => {
	const ctx = await setup({ delay: 80 });
	await login(ctx);
	expire(ctx);
	const refresh = settle(ctx.b.api.restoreSession(DID));
	await sleep(20);
	const browser = await login(ctx, { browser: event() });
	await refresh;
	assert.equal((await restoreSession(browser, ctx.config)).did, DID);
	assert.equal(ctx.pds.stats.replays, 0);
});

test('storage outages fail closed without destroying a valid cookie or session', async () => {
	const ctx = await setup();
	const browser = await login(ctx);
	const cookie = browser.cookies.get('did');
	const down = durableSessions(() => { throw new Error('TEST namespace unavailable'); });
	const config = resolveConfig({ cookieSecret: secret, sessions: down, states: ctx.states });
	const warn = console.warn;
	console.warn = () => {};
	try {
		assert.equal((await restoreSession(browser, config)).did, null);
	} finally {
		console.warn = warn;
	}
	assert.equal(browser.cookies.get('did'), cookie);
	assert.equal((await restoreSession(browser, ctx.config)).did, DID);
});

test('store errors never carry the session', async () => {
	const failing = durableSessions(() => ({
		idFromName: (n) => n,
		get: () => ({ fetch: async (_url, init) => { throw new Error(`boom ${init.body}`); } })
	}));
	const result = await settle(failing.set(DID, SESSION('secret')));
	assert.ok(result.error instanceof SessionLockError);
	assert.doesNotMatch(String(result.error.message) + String(result.error.cause ?? ''), /secret/);
});

test('getGrantInfo: recorded times are known, limits are assumed and marked as such', async () => {
	const ctx = await setup();
	assert.equal(await ctx.a.api.getGrantInfo(DID), null);
	const before = Date.now();
	await login(ctx);
	const info = await ctx.b.api.getGrantInfo(DID);
	assert.equal(info.did, DID);
	assert.equal(info.issuer, 'https://as.example.com');
	assert.deepEqual(info.scope, ['atproto']);
	assert.equal(info.refreshable, true);
	assert.ok(info.issuedAt.getTime() >= before && info.issuedAt.getTime() <= Date.now());
	assert.equal(info.refreshedAt.getTime(), info.issuedAt.getTime());
	assert.ok(info.accessTokenExpiresAt.getTime() > Date.now() + 3500_000);
	// The test client is the loopback (public) one: two weeks for both limits.
	assert.equal(info.confidential, false);
	assert.deepEqual(info.assumed, { ...referenceGrantLifetimes(false), source: 'reference-pds' });
	const twoWeeks = 14 * 86400_000;
	assert.equal(info.estimate.sessionEndsAt.getTime(), info.issuedAt.getTime() + twoWeeks);
	assert.equal(info.estimate.usableUntil.getTime(), info.issuedAt.getTime() + twoWeeks);
	assert.equal(ctx.pds.stats.tokenRequests.length, 0, 'reading grant info never refreshes');

	// A refresh moves refreshedAt and the refresh deadline, not the issue time or the session end.
	await sleep(5);
	await ctx.b.api.restoreSession(DID, { refresh: true });
	const after = await ctx.a.api.getGrantInfo(DID);
	assert.equal(after.issuedAt.getTime(), info.issuedAt.getTime());
	assert.ok(after.refreshedAt > info.refreshedAt);
	assert.equal(after.estimate.sessionEndsAt.getTime(), info.estimate.sessionEndsAt.getTime());
	assert.ok(after.estimate.refreshableUntil > info.estimate.refreshableUntil);
});

test('getGrantInfo: confidential limits, configured limits, and sessions without recorded times', async () => {
	const ctx = await setup();
	await login(ctx);
	const stored = ctx.sessions.data.get(DID);
	stored.authMethod = { method: 'private_key_jwt', kid: 'TEST' };
	const info = await ctx.a.api.getGrantInfo(DID);
	assert.equal(info.confidential, true);
	const year = 365.25 * 86400_000;
	assert.equal(info.assumed.session, 2 * year);
	assert.equal(info.assumed.refresh, year / 4);
	// Idle, the refresh limit ends it first; kept refreshed, the session limit does.
	assert.equal(info.estimate.usableUntil.getTime(), info.refreshedAt.getTime() + year / 4);
	assert.equal(info.estimate.usableUntilIfRefreshed.getTime(), info.issuedAt.getTime() + 2 * year);

	const custom = createAtprotoAuth({
		cookieSecret: secret, sessions: ctx.sessions, states: ctx.states,
		grantLifetimes: ({ issuer, confidential }) =>
			issuer === 'https://as.example.com' && confidential ? { session: 1000 } : undefined
	});
	const configured = await custom.api.getGrantInfo(DID);
	assert.equal(configured.assumed.source, 'configured');
	assert.equal(configured.assumed.session, 1000);
	assert.equal(configured.assumed.refresh, year / 4);
	assert.equal(configured.estimate.usableUntil.getTime(), info.issuedAt.getTime() + 1000);

	delete stored.svelteAtprotoGrant;
	const legacy = await ctx.a.api.getGrantInfo(DID);
	assert.equal(legacy.issuedAt, null);
	assert.equal(legacy.estimate.usableUntil, null, 'unknown is reported as unknown, not guessed');
	assert.ok(legacy.accessTokenExpiresAt);

	delete stored.tokenSet.refresh_token;
	const once = await ctx.a.api.getGrantInfo(DID);
	assert.equal(once.refreshable, false);
	assert.equal(once.estimate.usableUntil.getTime(), once.accessTokenExpiresAt.getTime());
});

test('a permission upgrade is a new grant: its issue time restarts', async () => {
	const ctx = await setup();
	const browser = await login(ctx);
	const first = await ctx.a.api.getGrantInfo(DID);
	await sleep(5);
	Object.assign(browser.locals, await restoreSession(browser, ctx.config));
	ctx.t.event = browser;
	await ctx.a.api.requestPermissions({ scope: POST });
	const state = [...ctx.states.data.keys()].at(-1);
	ctx.t.tokens.set(state, { scope: `atproto ${POST}`, did: DID });
	browser.url = new URL(`https://client.example.com/oauth/callback?state=${state}&code=${state}&iss=https://as.example.com`);
	await ctx.a.handlers.callback(browser).catch((e) => assert.equal(e.location, '/'));
	const second = await ctx.b.api.getGrantInfo(DID);
	assert.deepEqual(second.scope, ['atproto', POST]);
	assert.ok(second.issuedAt > first.issuedAt);
});

test('cloudflareSessions outside workerd runs the same store in this process', async () => {
	const { cloudflareSessions } = await import('../src/server/stores/cloudflare.ts');
	const one = cloudflareSessions('TEST_LOCAL_BINDING'), two = cloudflareSessions('TEST_LOCAL_BINDING');
	await one.set(DID, SESSION(1));
	assert.equal((await two.get(DID)).tokenSet.refresh_token, 'TEST-ONLY-r1', 'one process, one set of objects');
	assert.equal(await cloudflareSessions('TEST_OTHER_BINDING').get(DID), undefined);
	assert.equal(await cloudflareSessions('TEST_LOCAL_BINDING', { namespace: 'other' }).get(DID), undefined);
	await two.delete(DID);
	assert.equal(await one.get(DID), undefined);
	await assert.rejects(one.clear());
	assert.throws(() => cloudflareSessions({}), TypeError);

	// With `local`, sessions outlive the process's memory (a dev-server restart).
	const backing = memoryStore();
	await cloudflareSessions('TEST_PERSISTED', { local: backing }).set(DID, SESSION(2));
	assert.equal(backing.data.size, 1);
	assert.match([...backing.data.keys()][0], /did:plc:/);
});

test('CLI cloudflare-entry appends the Durable Object export once', async () => {
	const { execFileSync } = await import('node:child_process');
	const fs = await import('node:fs');
	const os = await import('node:os');
	const path = await import('node:path');
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'atproto-oauth-entry-'));
	try {
		const cli = path.resolve('dist/bin/cli.mjs');
		fs.writeFileSync(path.join(dir, 'worker.js'), 'export default { fetch() {} };\n');
		const run = () => execFileSync(process.execPath, [cli, 'cloudflare-entry', 'worker.js'], { cwd: dir, timeout: 20000 });
		run();
		run();
		const built = fs.readFileSync(path.join(dir, 'worker.js'), 'utf8');
		assert.equal(built.split("export { OAuthSessionStore } from '@svelte-atproto/oauth/cloudflare';").length, 2);
		assert.match(built, /^export default/);
		assert.throws(() => execFileSync(process.execPath, [cli, 'cloudflare-entry', 'missing.js'], { cwd: dir, stdio: 'pipe', timeout: 20000 }));
	} finally {
		fs.rmSync(dir, { recursive: true, force: true });
	}
});
