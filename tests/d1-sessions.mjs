import './support/register.mjs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { nodeRuntime, memoryStore, d1Store, event, DID, OTHER_DID, POST } from './support/runtime.mjs';
import { fakeD1, fakeD1Session } from './support/d1.mjs';
import { pdsRules, isolateLock } from './support/pds-rules.mjs';

const { createAtprotoAuth, SessionLockError, referenceGrantLifetimes } = await import('../src/server/index.ts');
const { resolveConfig } = await import('../src/server/config.ts');
const { restoreSession } = await import('../src/server/session.ts');
const { d1Sessions, d1SessionSchema, pruneD1Sessions, D1SessionSchemaError } = await import('../src/server/stores/d1.ts');
const { SESSION_COORDINATOR } = await import('../src/server/session-lock.ts');
const { coordinate } = await import('../src/server/coordinated.ts');
const { grantInfo } = await import('../src/server/grant.ts');
const secret = 'TEST-ONLY-cookie-secret';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const settle = (promise) => promise.then((value) => ({ value }), (error) => ({ error }));
const SESSION = (n, expires = Date.now() + 3600_000) => ({
	tokenSet: { sub: DID, iss: 'https://as.example.com', access_token: `TEST-ONLY-a${n}`, refresh_token: `TEST-ONLY-r${n}`, expires_at: expires }
});
const lockError = (reason) => (e) => e instanceof SessionLockError && e.reason === reason;
const isWrite = (statements) => statements[0].sql.includes('SET session_json');
const isAcquire = (statements) => statements[0].sql.startsWith('INSERT INTO');
/** Runs with console.warn captured. */
async function quiet(operation) {
	const warn = console.warn, messages = [];
	console.warn = (...args) => messages.push(args.join(' '));
	try {
		return { value: await operation(), messages };
	} finally {
		console.warn = warn;
	}
}

// ---- the store ----

test('store: a lease is needed to write, and only one is granted at a time', async () => {
	const store = await d1Store({ waitMs: 0 });
	const locks = store[SESSION_COORDINATOR];
	assert.equal(await store.get(DID), undefined);
	const a = await locks.begin(DID);
	assert.equal(a.exclusive, true);
	await assert.rejects(locks.begin(DID), lockError('busy'));
	await a.set(SESSION(1));
	assert.equal((await store.get(DID)).tokenSet.refresh_token, 'TEST-ONLY-r1');
	// The write ended the lease, and a lease is good for one write.
	await assert.rejects(a.set(SESSION(2)), lockError('lease_lost'));
	const b = await locks.begin(DID);
	assert.equal(b.session.tokenSet.refresh_token, 'TEST-ONLY-r1');
	await b.delete();
	assert.equal(await store.get(DID), undefined);
	assert.equal(store.row(DID), undefined, 'a deleted session leaves no row');
});

test('store: a waiter polls, gets the lock after the write, and sees the committed session', async () => {
	const store = await d1Store({ waitMs: 3000 });
	const locks = store[SESSION_COORDINATOR];
	const a = await locks.begin(DID);
	const waiting = locks.begin(DID);
	await sleep(150);
	await a.set(SESSION(7));
	const b = await waiting;
	assert.equal(b.session.tokenSet.refresh_token, 'TEST-ONLY-r7');
	await b.release();
});

test('store: waiting is bounded, and a lock that was never used leaves no row', async () => {
	const store = await d1Store({ waitMs: 300 });
	const locks = store[SESSION_COORDINATOR];
	const a = await locks.begin(DID);
	const started = Date.now();
	await assert.rejects(locks.begin(DID), lockError('busy'));
	assert.ok(Date.now() - started >= 250 && Date.now() - started < 1500);
	await a.release();
	assert.equal(store.row(DID), undefined);
});

test('store: a crashed holder is taken over after its lease, and is refused if it comes back', async () => {
	const store = await d1Store({ leaseMs: 2000, waitMs: 5000 });
	const locks = store[SESSION_COORDINATOR];
	const crashed = await locks.begin(DID);
	const started = Date.now();
	const next = await locks.begin(DID);
	assert.ok(Date.now() - started >= 1800, 'the lease was waited out in full');
	await assert.rejects(crashed.set(SESSION('stale')), lockError('lease_lost'));
	await next.set(SESSION(2));
	await assert.rejects(crashed.set(SESSION('stale')), lockError('lease_lost'));
	const again = await locks.begin(DID);
	await assert.rejects(crashed.delete(), lockError('lease_lost'));
	assert.equal(again.session.tokenSet.refresh_token, 'TEST-ONLY-r2');
});

test('store: a late holder that nobody replaced can still commit', async () => {
	const store = await d1Store({ leaseMs: 2000 });
	const late = await store[SESSION_COORDINATOR].begin(DID);
	store.expireLease(DID);
	await late.set(SESSION(3));
	assert.equal((await store.get(DID)).tokenSet.refresh_token, 'TEST-ONLY-r3');
});

test('store: leases are timed by the database, not by the clocks of the Workers', async () => {
	const store = await d1Store({ leaseMs: 30_000, waitMs: 0 });
	const locks = store[SESSION_COORDINATOR];
	const now = Date.now;
	for (const skew of [3600_000, -3600_000]) {
		Date.now = () => now() + skew;
		let held;
		try {
			held = await locks.begin(DID);
			// What is left for a token request is measured on the holder's own clock.
			const left = held.deadline - Date.now();
			assert.ok(left > 19_000 && left <= 20_000, `${left} ms of a 30 s lease, 10 s kept to store the result`);
		} finally {
			Date.now = now;
		}
		// A Worker whose clock is an hour off neither sees this lease as expired nor as eternal.
		await assert.rejects(locks.begin(DID), lockError('busy'));
		const expires = store.leaseOf(DID).expiresAt;
		assert.ok(Math.abs(expires - now() - 30_000) < 2000);
		await held.release();
	}
});

test('store: a fresh token needs no lock; an expiring one does', async () => {
	const store = await d1Store();
	const locks = store[SESSION_COORDINATOR];
	assert.equal((await locks.begin(DID, { unlessFreshFor: 45_000 })).exclusive, false, 'nothing stored');
	assert.equal(store.row(DID), undefined, 'reading an unknown account writes nothing');
	await store.set(DID, SESSION(1));
	store.db.queries.length = 0;
	const fresh = await locks.begin(DID, { unlessFreshFor: 45_000 });
	assert.equal(fresh.exclusive, false);
	assert.equal(fresh.session.tokenSet.refresh_token, 'TEST-ONLY-r1');
	assert.equal(store.db.queries.length, 1, 'one query for a normal request');
	await assert.rejects(fresh.set(SESSION(2)));
	await store.set(DID, SESSION(2, Date.now() + 20_000));
	const expiring = await locks.begin(DID, { unlessFreshFor: 45_000 });
	assert.equal(expiring.exclusive, true);
	await expiring.release();
	assert.equal((await store.get(DID)).tokenSet.refresh_token, 'TEST-ONLY-r2', 'release keeps the session');
});

test('store: a write that is repeated after later commits is still recognized', async () => {
	const store = await d1Store();
	const locks = store[SESSION_COORDINATOR];
	const first = await locks.begin(DID);
	// The write is stored, its reply is lost, and three others commit before it is repeated.
	let lost = false;
	store.db.intercept = async (statements, run) => {
		if (!isWrite(statements) || lost) return run();
		lost = true;
		run();
		store.db.intercept = null;
		for (const n of [2, 3, 4]) await (await locks.begin(DID)).set(SESSION(n));
		throw new Error('TEST reply lost');
	};
	await first.set(SESSION(1));
	assert.equal((await store.get(DID)).tokenSet.refresh_token, 'TEST-ONLY-r4', 'the repeat changed nothing');
	assert.equal(JSON.parse(store.row(DID).committed_leases).length, 4);
	// The history is bounded.
	for (let n = 5; n < 30; n++) await (await locks.begin(DID)).set(SESSION(n));
	assert.equal(JSON.parse(store.row(DID).committed_leases).length, 16);
});

test('store: every query runs on the binding itself; a withSession() object is refused', async () => {
	const db = fakeD1();
	db.sqlite.exec(d1SessionSchema());
	const replica = d1Sessions(() => fakeD1Session(db));
	for (const attempt of [replica.get(DID), replica.set(DID, SESSION(1)), replica.delete(DID), replica.clear(), replica[SESSION_COORDINATOR].begin(DID)])
		await assert.rejects(attempt, (e) => e instanceof TypeError && /withSession/.test(e.message));
	assert.equal(db.queries.length, 0);
	await assert.rejects(pruneD1Sessions(fakeD1Session(db)), TypeError);
	await assert.rejects(d1Sessions(() => ({})).get(DID), TypeError);
	assert.throws(() => d1Sessions(() => db, { table: 'x; DROP TABLE y' }), TypeError);
});

test('store: errors never carry the session or the statement; a missing table is named', async () => {
	const store = await d1Store();
	store.db.intercept = async (statements) => {
		throw new Error(`D1_ERROR: boom ${JSON.stringify(statements)}`);
	};
	const failed = await settle(store.set(DID, SESSION('secret')));
	assert.ok(lockError('unavailable')(failed.error));
	assert.doesNotMatch(`${failed.error.message}${failed.error.cause ?? ''}${failed.error.stack}`, /secret|INSERT/);
	const unmigrated = d1Sessions(() => fakeD1());
	await assert.rejects(unmigrated.get(DID), (e) => e instanceof D1SessionSchemaError && e.table === 'oauth_sessions');
	await assert.rejects(pruneD1Sessions(fakeD1()), D1SessionSchemaError);
});

test('store: a table with other columns fails at once with the schema error, without retries', async () => {
	const db = fakeD1();
	db.sqlite.exec('CREATE TABLE oauth_sessions (did TEXT PRIMARY KEY, session_json TEXT, lease_id TEXT, lease_expires_at INTEGER, written_at INTEGER) WITHOUT ROWID');
	const store = d1Sessions(() => db);
	const schema = (e) => e instanceof D1SessionSchemaError && /columns/.test(e.message);
	await assert.rejects(store.get(DID), schema);
	db.queries.length = 0;
	await assert.rejects(store[SESSION_COORDINATOR].begin(DID), schema);
	assert.equal(db.queries.length, 1, 'not retried: a migration is missing, not a connection');
	await assert.rejects(store.set(DID, SESSION(1)), schema);
	db.sqlite.exec('DROP TABLE oauth_sessions; CREATE TABLE oauth_sessions (did TEXT PRIMARY KEY, session_json TEXT) WITHOUT ROWID');
	await assert.rejects(pruneD1Sessions(db), schema);
});

// Second review, finding 2. A write that keeps the tokens (the request history migration) finds
// "its" tokens stored whether it went in or not, so they prove nothing.
test('store: a write that keeps the tokens is not taken for stored because the tokens match', async () => {
	const store = await d1Store();
	const locks = store[SESSION_COORDINATOR];
	await store.set(DID, SESSION(1));
	const withHistory = { ...SESSION(1), svelteAtproto: { version: 1, requestedScope: ['atproto'] } };
	// The database is unreachable for every write; reads work.
	let writes = 0;
	store.db.intercept = async (statements, run) => {
		if (!isWrite(statements)) return run();
		writes++;
		throw new Error('TEST database unreachable');
	};
	const failing = await locks.begin(DID);
	await assert.rejects(failing.set(withHistory), lockError('unavailable'));
	await failing.release();
	assert.equal(writes, 4);
	assert.equal((await store.get(DID)).svelteAtproto, undefined, 'nothing was stored, and nothing claims otherwise');
	// The holder's lease was taken over by someone who released without writing.
	store.db.intercept = null;
	const slow = await locks.begin(DID);
	store.expireLease(DID);
	await (await locks.begin(DID)).release();
	await assert.rejects(slow.set(withHistory), lockError('lease_lost'));
	// A write that did go in is still recognized when repeated, by its lease id.
	let lost = false;
	store.db.intercept = async (statements, run) => {
		if (!isWrite(statements) || lost) return run();
		lost = true;
		run();
		throw new Error('TEST reply lost');
	};
	await (await locks.begin(DID)).set(withHistory);
	assert.deepEqual((await store.get(DID)).svelteAtproto.requestedScope, ['atproto']);
	// And new tokens still count as evidence once the lease id has left the bounded history.
	store.db.intercept = null;
	const rotating = await locks.begin(DID);
	store.db.intercept = async (statements, run) => {
		if (!isWrite(statements)) return run();
		run();
		store.db.sqlite.prepare("UPDATE oauth_sessions SET committed_leases = '[]'").run();
		store.db.intercept = null;
		throw new Error('TEST reply lost');
	};
	await rotating.set(SESSION(2));
});

test('store: the columns answer bulk questions without reading any session', async () => {
	const store = await d1Store();
	const day = 86400_000, now = Date.now();
	const put = (did, issuedAt, refreshedAt, confidential) => store.set(did, {
		...SESSION(did),
		authMethod: confidential ? { method: 'private_key_jwt', kid: 'TEST' } : { method: 'none' },
		svelteAtprotoGrant: { issuedAt, refreshedAt }
	});
	await put(DID, now - 10 * day, now - day, true);
	await put(OTHER_DID, now - 10 * day, now - day, false);
	const row = store.row(DID);
	assert.equal(row.issued_at, now - 10 * day);
	assert.equal(row.refreshed_at, now - day);
	assert.equal(row.confidential, 1);
	assert.equal(row.issuer, 'https://as.example.com');
	assert.ok(Math.abs(row.written_at - now) < 5000);
	assert.equal(row.access_token_expires_at, JSON.parse(row.session_json).tokenSet.expires_at);
	// Which accounts hold a grant that should still work in 30 days, by the reference PDS's limits?
	const lifetimes = { 1: referenceGrantLifetimes(true), 0: referenceGrantLifetimes(false) };
	const outlasting = (await store.db.prepare(
		`SELECT did FROM oauth_sessions WHERE session_json IS NOT NULL AND issued_at +
			CASE confidential WHEN 1 THEN ?1 ELSE ?2 END > ?3`
	).bind(lifetimes[1].session, lifetimes[0].session, now + 30 * day).all()).results;
	assert.deepEqual(outlasting, [{ did: DID }]);
});

test('pruneD1Sessions removes sessions idle for 400 days and rows of abandoned logins', async () => {
	const store = await d1Store();
	const locks = store[SESSION_COORDINATOR];
	const ago = (did, days) => store.db.sqlite
		.prepare('UPDATE oauth_sessions SET written_at = written_at - ?2 WHERE did = ?1').run(did, days * 86400_000);
	const dids = ['did:plc:idle', 'did:plc:active', 'did:plc:abandoned', 'did:plc:pending', 'did:plc:month'];
	for (const did of [dids[0], dids[1], dids[4]]) await store.set(did, SESSION(did));
	await locks.begin(dids[2]);
	await locks.begin(dids[3]);
	ago(dids[0], 401);
	ago(dids[1], 399);
	ago(dids[2], 2);
	store.expireLease(dids[2]);
	ago(dids[4], 31);
	assert.equal(await pruneD1Sessions(store.db), 2);
	assert.deepEqual([...store.data.keys()].sort(), [dids[1], dids[4]].sort(), '399 days is kept');
	assert.ok(store.row(dids[3]), 'a login in progress is left alone');
	// Taking the lock does not renew `written_at`: an old session can be in the middle of a
	// refresh or a login. Deleting its row would let a second holder in next to the first.
	const busy = 'did:plc:busy';
	await store.set(busy, SESSION(busy));
	ago(busy, 401);
	const held = await locks.begin(busy);
	assert.equal(await pruneD1Sessions(store.db), 0, 'a row whose lock is held is left alone');
	await held.set(SESSION('refreshed'));
	assert.equal((await store.get(busy)).tokenSet.refresh_token, 'TEST-ONLY-rrefreshed');
	assert.equal(await pruneD1Sessions(store.db), 0, 'and the write made it current');
	ago(busy, 401);
	await locks.begin(busy);
	store.expireLease(busy);
	assert.equal(await pruneD1Sessions(store.db), 1, 'a lease that ran out protects nothing');
	assert.equal(await pruneD1Sessions(store.db, { idleDays: 400 }), 0);
	assert.equal(await pruneD1Sessions(store.db, { idleDays: 30, limit: 1 }), 1, 'at most `limit` per call');
	assert.equal(await pruneD1Sessions(store.db, { idleDays: 30 }), 1);
	assert.equal(store.data.size, 0);
	assert.equal(await pruneD1Sessions(store.db), 0);
});

test('store: waiting out a lease stays far below 50 queries per invocation', async () => {
	// The longest wait with default settings is a login or logout behind a crashed holder: 32 s.
	const store = await d1Store();
	const locks = store[SESSION_COORDINATOR];
	await locks.begin(DID);
	// Keep the lock held for as long as the caller waits.
	store.db.sqlite.prepare('UPDATE oauth_sessions SET lease_expires_at = lease_expires_at + 600000').run();
	store.db.queries.length = 0;
	const started = Date.now();
	await assert.rejects(locks.begin(DID, { patient: true }), lockError('busy'));
	assert.ok(Date.now() - started >= 31_000);
	assert.ok(store.db.queries.length <= 32, `${store.db.queries.length} queries`);
});

// ---- the library on top of it ----

async function setup({ delay = 0, scope = ['atproto', POST], store = {} } = {}) {
	const t = nodeRuntime();
	const pds = pdsRules(t, { delay });
	const first = await d1Store();
	const second = await d1Store(store, first.db);
	const states = memoryStore();
	const input = (sessions) => ({ cookieSecret: secret, scope, sessions, states, requestLock: isolateLock() });
	const a = createAtprotoAuth(input(first)), b = createAtprotoAuth(input(second));
	return { t, pds, db: first.db, sessions: first, second, states, a, b, config: resolveConfig(input(first)), configB: resolveConfig(input(second)) };
}
async function finish(ctx, browser, grant, auth = ctx.a) {
	const state = [...ctx.states.data.keys()].at(-1);
	ctx.t.tokens.set(state, { scope: grant, did: ctx.t.did });
	browser.url = new URL(`https://client.example.com/oauth/callback?state=${state}&code=${state}&iss=https://as.example.com`);
	return auth.handlers.callback(browser).catch((e) => e.location);
}
async function login(ctx, { did = DID, browser = ctx.t.event, grant = 'atproto' } = {}) {
	ctx.t.did = did;
	ctx.t.event = browser;
	await ctx.a.api.startLogin({ handle: 'test.example.com', scope: 'atproto' });
	assert.equal(await finish(ctx, browser, grant), '/');
	return browser;
}
async function upgrade(ctx, browser) {
	Object.assign(browser.locals, await restoreSession(browser, ctx.config));
	ctx.t.event = browser;
	await ctx.a.api.requestPermissions({ scope: POST });
	return finish(ctx, browser, `atproto ${POST}`);
}
const expire = (ctx, did = DID) => (ctx.sessions.data.get(did).tokenSet.expires_at = 0);
const ping = (session) => session.handle('/xrpc/app.example.ping');
const refreshToken = (ctx) => ctx.sessions.data.get(DID).tokenSet.refresh_token;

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
	assert.ok(ctx.pds.stats.nonceChallenges >= 2, 'the nonce retry of the token request went through the lock too');
	const current = ctx.pds.current().access;
	for (const restored of [own1, own2, invite1, invite2]) {
		assert.equal(restored.did, DID);
		assert.equal((await restored.session.getTokenSet()).access_token, current);
		assert.equal((await ping(restored.session)).status, 200, 'the PDS accepts the token with this key');
	}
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
	assert.equal(ctx.sessions.leaseOf(DID), undefined, 'the lock was released');
	ctx.t.fetch = transport;
	assert.equal((await ctx.b.api.restoreSession(DID)).did, DID);
});

test('a busy lock fails the request as temporary: cookie and session are kept', async () => {
	const ctx = await setup({ store: { waitMs: 50 } });
	const host = await login(ctx);
	const cookie = host.cookies.get('did');
	expire(ctx);
	const held = await ctx.sessions[SESSION_COORDINATOR].begin(DID);
	await assert.rejects(ctx.b.api.restoreSession(DID), lockError('busy'));
	// Instance B has the short wait; the hook treats the busy lock like any transient failure.
	assert.equal((await quiet(() => restoreSession(host, ctx.configB))).value.did, null);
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
	ctx.sessions.expireLease(DID);
	assert.equal((await ctx.a.api.restoreSession(DID)).did, DID);
	const good = refreshToken(ctx);
	await assert.rejects(stale.set({ ...old, tokenSet: { ...old.tokenSet, refresh_token: 'TEST-ONLY-stale' } }), lockError('lease_lost'));
	assert.equal(refreshToken(ctx), good);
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

// Review finding 2. Fails if the deadline counts from before the wait: after 3 s of waiting
// nothing would be left of a 3 s lease, and every caller behind a crashed holder would fail.
test('a caller that waits out a crashed holder’s whole lease then refreshes successfully', async () => {
	const ctx = await setup({ delay: 500, store: { leaseMs: 3000, waitMs: 8000 } });
	await login(ctx);
	expire(ctx);
	// A Worker took the lock for a refresh and died.
	await ctx.second[SESSION_COORDINATOR].begin(DID);
	const started = Date.now();
	const restored = await ctx.b.api.restoreSession(DID);
	assert.ok(Date.now() - started >= 2800, 'the whole lease was waited out');
	assert.equal(restored.did, DID);
	assert.equal(ctx.pds.stats.refreshes, 1);
	assert.equal(refreshToken(ctx), ctx.pds.current().refresh);
});

// Second review, finding 4. The SDK gives a session lookup 30 s, counted from before the wait
// for the lock (SessionGetter.get), so a wait of 30 s or more would end in a timeout right after
// the lease was granted. The wait is capped at 20 s instead. Runs in real time: the lease is
// timed by SQLite's clock and the SDK's timer is AbortSignal.timeout, neither of which a fake
// clock reaches.
test('behind a crashed holder of a default 30 s lease, a caller gives up as busy after 20 s and succeeds once the lease ran out', async () => {
	const ctx = await setup({ delay: 300, store: { waitMs: 45_000 } });
	const browser = await login(ctx);
	const cookie = browser.cookies.get('did');
	expire(ctx);
	await ctx.sessions[SESSION_COORDINATOR].begin(DID);
	assert.ok(ctx.sessions.leaseOf(DID).expiresAt - Date.now() > 29_000, 'the default lease');
	const started = Date.now();
	await assert.rejects(ctx.b.api.restoreSession(DID), lockError('busy'), 'busy, not a timeout from inside the SDK');
	const waited = Date.now() - started;
	assert.ok(waited >= 19_500 && waited < 24_000, `gave up after ${waited} ms although 45 s were asked for`);
	assert.equal(ctx.pds.stats.tokenRequests.length, 0);
	assert.equal(browser.cookies.get('did'), cookie);
	// The next request arrives while the lease still runs, waits out the rest and refreshes with
	// the whole of its own lease in front of it.
	const restored = await ctx.b.api.restoreSession(DID);
	assert.ok(Date.now() - started >= 29_500, 'the 30 s lease was waited out');
	assert.equal(restored.did, DID);
	assert.equal(ctx.pds.stats.refreshes, 1);
	assert.equal(refreshToken(ctx), ctx.pds.current().refresh);
	assert.equal((await restoreSession(browser, ctx.config)).did, DID);
});

// Review finding 1. Without pinning, the old object reads the new grant's tokens, the PDS
// refuses them for its key, the SDK forces a refresh with the new grant's refresh token signed
// by the old key, and the PDS deletes the new grant.
test('a session restored for a DID never touches the grant of a later login', async () => {
	const ctx = await setup();
	await login(ctx);
	const old = await ctx.b.api.restoreSession(DID);
	assert.equal((await ping(old.session)).status, 200);
	const browser = await login(ctx, { browser: event() });
	const replacement = structuredClone(ctx.sessions.data.get(DID));
	const requests = ctx.pds.stats.tokenRequests.length;

	await assert.rejects(ping(old.session), 'requests fail closed');
	await assert.rejects(old.session.getTokenInfo(true), 'a forced refresh too');
	await assert.rejects(old.session.signOut());
	assert.equal(ctx.pds.stats.tokenRequests.length, requests, 'no refresh was sent for it');
	assert.equal(ctx.pds.stats.keyMismatches, 0, 'the new tokens were never used with the old key');
	assert.deepEqual(ctx.sessions.data.get(DID), replacement, 'the new grant is stored unchanged');
	assert.equal(ctx.pds.alive(), true);
	assert.equal((await restoreSession(browser, ctx.config)).did, DID);
	assert.equal((await ping((await ctx.b.api.restoreSession(DID)).session)).status, 200);
});

test('the cookie’s session object from before a permission upgrade never touches the upgraded grant', async () => {
	const ctx = await setup();
	const browser = await login(ctx);
	const before = await restoreSession(browser, ctx.config);
	assert.equal((await ping(before.session)).status, 200);
	// The upgrade keeps the login generation, so the generation check alone lets the old object on.
	const generation = ctx.sessions.data.get(DID).svelteAtprotoSessionId;
	assert.equal(await upgrade(ctx, browser), '/');
	assert.equal(ctx.sessions.data.get(DID).svelteAtprotoSessionId, generation);
	const upgraded = structuredClone(ctx.sessions.data.get(DID));
	const requests = ctx.pds.stats.tokenRequests.length;

	await assert.rejects(ping(before.session));
	await assert.rejects(before.session.getTokenInfo(true));
	assert.equal(ctx.pds.stats.tokenRequests.length, requests);
	assert.equal(ctx.pds.stats.keyMismatches, 0);
	assert.deepEqual(ctx.sessions.data.get(DID), upgraded);
	assert.equal(ctx.pds.alive(), true);
	const after = await restoreSession(browser, ctx.config);
	assert.equal((await ping(after.session)).status, 200);
	assert.match((await after.session.getTokenInfo()).scope, /app\.example\.post/);
});

test('an old session object does not write a refresh in flight over a new login', async () => {
	const ctx = await setup({ delay: 150 });
	await login(ctx);
	expire(ctx);
	// The refresh holds the lock; the login waits for it and replaces what it stored.
	const refresh = settle(ctx.b.api.restoreSession(DID));
	await sleep(40);
	const browser = await login(ctx, { browser: event() });
	const refreshed = await refresh;
	const replacement = refreshToken(ctx);
	assert.equal(ctx.pds.current().refresh, replacement);
	if (refreshed.value) await assert.rejects(refreshed.value.session.getTokenInfo());
	assert.equal(refreshToken(ctx), replacement);
	assert.equal((await restoreSession(browser, ctx.config)).did, DID);
	assert.equal(ctx.pds.stats.replays, 0);
});

// Review finding 3. With a single remembered lease id, the repeated write is answered
// "lease lost", the SDK revokes the token it could not store, and the PDS, which finds a grant
// by its used refresh tokens too, deletes the grant the other instance is using.
test('a write whose reply was lost is not revoked when another refresh commits before the retry', async () => {
	const ctx = await setup();
	await login(ctx);
	expire(ctx);
	let lost = false;
	ctx.db.intercept = async (statements, run) => {
		if (!isWrite(statements) || lost) return run();
		lost = true;
		run();
		ctx.db.intercept = null;
		await ctx.a.api.restoreSession(DID, { refresh: true });
		throw new Error('TEST reply lost');
	};
	const restored = await ctx.b.api.restoreSession(DID);
	assert.equal(lost, true);
	assert.equal(restored.did, DID);
	assert.equal(ctx.pds.stats.refreshes, 2);
	assert.deepEqual(ctx.pds.stats.revokeRequests, [], 'nothing was revoked');
	assert.equal(ctx.pds.alive(), true);
	assert.equal(refreshToken(ctx), ctx.pds.current().refresh);
	assert.equal((await ping(restored.session)).status, 200);
});

test('a write whose reply and retries all failed is read back before failure is reported', async () => {
	const ctx = await setup();
	await login(ctx);
	expire(ctx);
	let attempts = 0;
	ctx.db.intercept = async (statements, run) => {
		if (!isWrite(statements)) return run();
		if (attempts++ === 0) run();
		throw new Error('TEST database unreachable');
	};
	const restored = await ctx.b.api.restoreSession(DID);
	assert.equal(attempts, 4, 'retried with backoff');
	assert.equal(restored.did, DID);
	assert.deepEqual(ctx.pds.stats.revokeRequests, []);
	assert.equal(refreshToken(ctx), ctx.pds.current().refresh);
});

test('a write that never arrived is reported as failed', async () => {
	const ctx = await setup();
	await login(ctx);
	expire(ctx);
	const before = refreshToken(ctx);
	ctx.db.intercept = async (statements, run) => {
		if (!isWrite(statements)) return run();
		throw new Error('TEST database unreachable');
	};
	await assert.rejects(ctx.b.api.restoreSession(DID), lockError('unavailable'));
	ctx.db.intercept = null;
	assert.equal(refreshToken(ctx), before, 'nothing false was stored');
	// The known limit: the new token was received and could not be stored. The stored refresh
	// token is used now, so the next refresh ends the grant.
	assert.deepEqual(ctx.pds.stats.revokeRequests, [], 'the SDK’s revocation of the new token was not sent');
	assert.equal(ctx.pds.alive(), true);
	assert.equal(await ctx.a.api.restoreSession(DID, { refresh: true }), null);
	assert.equal(ctx.pds.stats.replays, 1);
	assert.equal(ctx.pds.alive(), false);
});

// Second review, finding 9.1. The write is in, but no reply and no read gets through. The SDK
// then revokes the new token. Sent, that request would end a grant that is stored and in use.
test('a write that went in while the database answered nothing does not get its grant revoked', async () => {
	const ctx = await setup();
	await login(ctx);
	expire(ctx);
	let down = false, queries = 0;
	ctx.db.intercept = async (statements, run) => {
		if (!down && !isWrite(statements)) return run();
		if (!down) run();
		down = true;
		queries++;
		throw new Error('TEST database unreachable');
	};
	await assert.rejects(ctx.b.api.restoreSession(DID), lockError('unavailable'));
	assert.ok(queries >= 6, 'four writes, then reads');
	ctx.db.intercept = null;
	assert.deepEqual(ctx.pds.stats.revokeRequests, [], 'no revocation left the process');
	assert.equal(ctx.pds.alive(), true);
	assert.equal(refreshToken(ctx), ctx.pds.current().refresh, 'the stored session is the live one');
	const restored = await ctx.a.api.restoreSession(DID);
	assert.equal((await ping(restored.session)).status, 200);
});

test('a login whose session could not be stored is still revoked', async () => {
	const ctx = await setup();
	ctx.db.intercept = async (statements, run) => {
		if (!isWrite(statements)) return run();
		throw new Error('TEST database unreachable');
	};
	ctx.t.did = DID;
	await ctx.a.api.startLogin({ handle: 'test.example.com', scope: 'atproto' });
	assert.equal(await finish(ctx, ctx.t.event, 'atproto'), '/?error=auth_failed');
	assert.equal(ctx.pds.stats.revoked, 1, 'nobody holds that grant: revoking it is right');
	assert.equal(ctx.pds.alive(), false);
});

// Review finding 4: nothing is kept in memory that could run ahead of the database, and a
// failed release fails nothing.
test('a failing unlock does not fail the request, and the lock ends with its lease', async () => {
	const ctx = await setup({ store: { leaseMs: 2000, waitMs: 5000 } });
	const browser = await login(ctx);
	ctx.db.intercept = async (statements, run) => {
		if (statements.some((s) => /SET lease_id = NULL, lease_expires_at = NULL\s+WHERE/.test(s.sql))) throw new Error('TEST release failed');
		return run();
	};
	// A logout with a cookie of another generation takes the lock, changes nothing and releases.
	const stale = event();
	for (const [name, value] of browser.cookies.values) stale.cookies.set(name, value);
	await login(ctx, { browser: event() });
	ctx.t.event = stale;
	// Instance B has the 2 s lease.
	assert.deepEqual(await ctx.b.api.logout(), { ok: true });
	assert.ok(ctx.sessions.leaseOf(DID), 'the lease is still stored');
	assert.equal((await ctx.b.api.restoreSession(DID)).did, DID, 'reads do not need the lock');
	assert.equal((await ctx.b.api.restoreSession(DID, { refresh: true })).did, DID, 'and it is taken over after its time');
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
	assert.equal(ctx.pds.stats.revoked, 1);
	assert.equal(ctx.pds.alive(), false);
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
	assert.equal(ctx.pds.alive(), true, 'the revocation of the old grant left the new one alone');
});

test('logout waits for a refresh in flight instead of racing it', async () => {
	const ctx = await setup({ delay: 150 });
	const browser = await login(ctx);
	expire(ctx);
	const refresh = settle(ctx.b.api.restoreSession(DID));
	await sleep(40);
	ctx.t.event = browser;
	await ctx.a.api.logout();
	await refresh;
	assert.equal(ctx.sessions.data.has(DID), false, 'the refreshed token was not written back after logout');
	assert.equal(ctx.pds.stats.replays, 0);
	assert.equal(ctx.pds.alive(), false, 'and the refreshed grant was revoked');
});

// Review finding 7: the case of the test that is skipped for this store in server-auth.mjs.
test('logout serializes with an upgrade commit already holding the session lock', async () => {
	const ctx = await setup();
	const browser = await login(ctx);
	Object.assign(browser.locals, await restoreSession(browser, ctx.config));
	ctx.t.event = browser;
	await ctx.a.api.requestPermissions({ scope: POST });
	// Hold the upgrade's commit after it took the lock, before its write.
	const entered = Promise.withResolvers(), released = Promise.withResolvers();
	ctx.db.intercept = async (statements, run) => {
		if (isWrite(statements) && statements[0].values[2].includes('app.example.post')) {
			entered.resolve();
			await released.promise;
		}
		return run();
	};
	const callback = finish(ctx, browser, `atproto ${POST}`);
	await entered.promise;
	assert.ok(ctx.sessions.leaseOf(DID), 'the commit holds the lock');
	const acquires = () => ctx.db.queries.filter((sql) => sql.startsWith('INSERT INTO')).length;
	const before = acquires();
	let loggedOut = false;
	const logout = ctx.b.api.logout().then(() => (loggedOut = true));
	await sleep(400);
	assert.equal(loggedOut, false, 'logout waits for the lock');
	assert.ok(acquires() > before, 'by asking for it again');
	released.resolve();
	assert.equal(await callback, '/');
	await logout;
	assert.equal(ctx.sessions.data.has(DID), false, 'the upgraded session did not survive the logout');
	assert.equal(browser.cookies.get('did'), undefined);
	// The grant from before the upgrade is a separate one at the server: the SDK revokes it once
	// the upgrade is stored, and logout revokes the upgraded one.
	assert.equal(ctx.pds.stats.revokeRequests.length, 2);
	assert.equal(ctx.pds.alive(DID), false, 'neither grant is left live');
});

test('a login completes while that account’s session is locked by a refresh', async () => {
	const ctx = await setup({ delay: 150 });
	await login(ctx);
	expire(ctx);
	const refresh = settle(ctx.b.api.restoreSession(DID));
	await sleep(40);
	const browser = await login(ctx, { browser: event() });
	await refresh;
	assert.equal((await restoreSession(browser, ctx.config)).did, DID);
	assert.equal(ctx.pds.stats.replays, 0);
});

// The two read-failure cases that are skipped for this store in server-auth/-security.mjs.
test('storage outages fail closed without destroying a valid cookie or session', async () => {
	const ctx = await setup();
	const browser = await login(ctx);
	const cookie = browser.cookies.get('did');
	ctx.db.intercept = async () => {
		throw new Error('TEST database unreachable');
	};
	const { value, messages } = await quiet(() => restoreSession(browser, ctx.config));
	assert.equal(value.did, null);
	assert.deepEqual(messages, ['atproto-oauth: session restoration temporarily failed (SessionLockError)']);
	await assert.rejects(ctx.b.api.restoreSession(DID), lockError('unavailable'));
	await assert.rejects(ctx.b.api.getGrantInfo(DID), lockError('unavailable'));
	ctx.db.intercept = null;
	assert.equal(browser.cookies.get('did'), cookie);
	assert.equal((await restoreSession(browser, ctx.config)).did, DID);
});

test('one failed read does not clear the valid identity cookie', async () => {
	const ctx = await setup();
	const browser = await login(ctx);
	const cookie = browser.cookies.get('did');
	let failed = false;
	ctx.db.intercept = async (statements, run) => {
		if (failed) return run();
		failed = true;
		throw new Error('TEST one-off failure');
	};
	assert.equal((await quiet(() => restoreSession(browser, ctx.config))).value.did, null);
	assert.equal(failed, true);
	assert.equal(browser.cookies.get('did'), cookie);
	assert.equal((await restoreSession(browser, ctx.config)).did, DID);
});

// With this store the request history is not read again during a refresh: it comes with the
// lock. What can fail there is taking the lock, which is repeated once.
test('a failure while taking the lock for a refresh is retried, and the refresh keeps the request history', async () => {
	const ctx = await setup();
	const browser = await login(ctx);
	expire(ctx);
	let failed = false;
	ctx.db.intercept = async (statements, run) => {
		if (!isAcquire(statements) || failed) return run();
		failed = true;
		throw new Error('TEST one-off failure');
	};
	assert.equal((await restoreSession(browser, ctx.config)).did, DID);
	assert.equal(failed, true);
	assert.equal(ctx.pds.stats.refreshes, 1);
	assert.deepEqual(ctx.pds.stats.revokeRequests, []);
	const stored = ctx.sessions.data.get(DID);
	assert.ok(stored.tokenSet.expires_at > Date.now());
	assert.deepEqual(stored.svelteAtproto.requestedScope, ['atproto']);
	assert.equal((await restoreSession(browser, ctx.config)).did, DID, 'refresh must preserve the cookie generation');
});

// Review finding 11.
test('logout reports failure when the stored session could not be deleted', async () => {
	const ctx = await setup({ store: { waitMs: 50, leaseMs: 2000 } });
	const browser = await login(ctx);
	const cookie = browser.cookies.get('did');
	ctx.t.event = browser;
	ctx.db.intercept = async () => {
		throw new Error('TEST database unreachable');
	};
	const down = await quiet(() => settle(ctx.a.api.logout()));
	assert.equal(down.value.error.status, 503);
	assert.deepEqual(down.messages, ['atproto-oauth: logout could not delete the stored session (SessionLockError)']);
	ctx.db.intercept = null;
	assert.equal(browser.cookies.get('did'), cookie, 'still signed in, and told so');
	assert.equal(ctx.sessions.data.has(DID), true);
	// The lock could not even be taken, so the session was never read: nothing was revoked.
	assert.deepEqual(ctx.pds.stats.revokeRequests, []);
	assert.equal((await ctx.a.handlers.logout(browser).catch((e) => e)).status, 200);
	assert.equal(browser.cookies.get('did'), undefined);
	assert.equal(await ctx.b.api.restoreSession(DID), null);
});

test('logout whose delete fails after the session was read: the grant is revoked, the call fails, cookie and row stay', async () => {
	const ctx = await setup();
	const browser = await login(ctx);
	const cookie = browser.cookies.get('did');
	ctx.t.event = browser;
	ctx.db.intercept = async (statements, run) => {
		if (statements[0].sql.startsWith('DELETE FROM')) throw new Error('TEST database unreachable');
		return run();
	};
	const failed = await quiet(() => settle(ctx.a.api.logout()));
	assert.equal(failed.value.error.status, 503);
	assert.deepEqual(failed.messages, ['atproto-oauth: logout could not delete the stored session (SessionLockError)']);
	assert.equal(ctx.pds.stats.revoked, 1, 'revoked at the authorization server all the same');
	assert.equal(ctx.pds.alive(), false);
	assert.equal(browser.cookies.get('did'), cookie);
	assert.equal(ctx.sessions.data.has(DID), true);
	ctx.db.intercept = null;
	// The stored tokens no longer work anywhere; a second logout finishes the job.
	assert.equal((await ping((await ctx.b.api.restoreSession(DID)).session)).status, 401);
	assert.deepEqual(await ctx.a.api.logout(), { ok: true });
	assert.equal(ctx.sessions.data.has(DID), false);
	assert.equal(browser.cookies.get('did'), undefined);
});

test('logout succeeds when only the revocation fails, and says which part failed', async () => {
	const ctx = await setup();
	const browser = await login(ctx);
	ctx.t.event = browser;
	const transport = ctx.t.fetch;
	ctx.t.fetch = async (url, options) => {
		const request = url instanceof Request ? url : new Request(url, options);
		// The SDK ignores a failed /revoke; only a failed metadata lookup reaches us. Instance b has
		// not looked it up yet (metadata is cached per auth instance).
		if (new URL(request.url).pathname === '/.well-known/oauth-authorization-server') throw new Error('SCRIPTED NETWORK OUTAGE');
		return transport(request);
	};
	const { value, messages } = await quiet(() => ctx.b.api.logout());
	assert.deepEqual(value, { ok: true });
	assert.deepEqual(messages, ['atproto-oauth: session revocation failed']);
	assert.equal(ctx.sessions.data.has(DID), false);
	assert.equal(browser.cookies.get('did'), undefined);
});

test('a signed-in request reads the session once; getPermissions adds two reads', async () => {
	const ctx = await setup();
	const browser = await login(ctx);
	ctx.db.queries.length = 0;
	Object.assign(browser.locals, await restoreSession(browser, ctx.config));
	assert.equal(ctx.db.queries.length, 1);
	ctx.t.event = browser;
	assert.equal((await ctx.a.api.getPermissions()).did, DID);
	assert.equal(ctx.db.queries.length, 3);
	assert.equal(await ctx.a.api.can({ type: 'repo', collection: 'app.example.post', action: 'create' }), false);
});

// Review finding 12.
test('the refresh rule holds for any spelling of the content type and keeps the caller’s abort signal', async () => {
	const sent = [];
	const session = SESSION(1, 0);
	const coordinator = {
		leaseMs: 30_000,
		begin: async () => ({ exclusive: true, session, deadline: Date.now() + 5000, set: async () => {}, delete: async () => {}, release: async () => {} })
	};
	const access = coordinate(coordinator, { get: async () => session }, async (input, init) => {
		const request = new Request(input, init);
		sent.push(request);
		return new Response('{}');
	});
	const refresh = (init = {}) => access.fetch('https://as.example.com/token', {
		method: 'post', headers: { 'Content-Type': 'Application/X-WWW-Form-Urlencoded; charset=UTF-8' },
		body: 'grant_type=refresh_token&refresh_token=TEST-ONLY-r1', ...init
	});
	await assert.rejects(refresh(), 'outside the lock nothing is sent');
	assert.equal(sent.length, 0);
	const controller = new AbortController();
	await access.lock(DID, async () => {
		await refresh({ signal: controller.signal });
		assert.equal(sent.length, 1);
		assert.equal(sent[0].signal.aborted, false);
		controller.abort();
		assert.equal(sent[0].signal.aborted, true, 'the caller’s signal still reaches the request');
		// A refresh token of another session is never sent under this lease.
		await assert.rejects(refresh({ body: 'grant_type=refresh_token&refresh_token=TEST-ONLY-other' }));
		assert.equal(sent.length, 1);
	});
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
	assert.equal(ctx.sessions.row(DID).issued_at, info.issuedAt.getTime(), 'the column holds the same time');

	// A refresh moves refreshedAt and the refresh deadline, not the issue time or the session end.
	await sleep(5);
	await ctx.b.api.restoreSession(DID, { refresh: true });
	const after = await ctx.a.api.getGrantInfo(DID);
	assert.equal(after.issuedAt.getTime(), info.issuedAt.getTime());
	assert.ok(after.refreshedAt > info.refreshedAt);
	assert.equal(after.estimate.sessionEndsAt.getTime(), info.estimate.sessionEndsAt.getTime());
	assert.ok(after.estimate.refreshableUntil > info.estimate.refreshableUntil);
	assert.equal(ctx.sessions.row(DID).refreshed_at, after.refreshedAt.getTime());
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
	// A limit that is not a usable number is not "configured".
	for (const bad of [Infinity, NaN, 0, -1]) {
		const ignored = grantInfo(DID, stored, () => ({ session: bad, refresh: bad }));
		assert.deepEqual(ignored.assumed, { ...referenceGrantLifetimes(true), source: 'reference-pds' });
		assert.ok(ignored.estimate.usableUntil);
	}

	delete stored.svelteAtprotoGrant;
	stored.authMethod = { method: 'none' };
	const legacy = await ctx.a.api.getGrantInfo(DID);
	assert.equal(legacy.issuedAt, null);
	assert.equal(legacy.estimate.usableUntil, null, 'unknown is reported as unknown, not guessed');
	assert.ok(legacy.accessTokenExpiresAt);
	// A refresh records when it happened. The issue time stays unknown until the next sign-in.
	await ctx.b.api.restoreSession(DID, { refresh: true });
	const refreshed = await ctx.a.api.getGrantInfo(DID);
	assert.ok(refreshed.refreshedAt);
	assert.equal(refreshed.issuedAt, null);
	assert.equal(refreshed.estimate.usableUntil, null);

	delete ctx.sessions.data.get(DID).tokenSet.refresh_token;
	const once = await ctx.a.api.getGrantInfo(DID);
	assert.equal(once.refreshable, false);
	assert.equal(once.estimate.usableUntil.getTime(), once.accessTokenExpiresAt.getTime());
});

test('a permission upgrade is a new grant: its issue time restarts', async () => {
	const ctx = await setup();
	const browser = await login(ctx);
	const first = await ctx.a.api.getGrantInfo(DID);
	await sleep(5);
	assert.equal(await upgrade(ctx, browser), '/');
	const second = await ctx.b.api.getGrantInfo(DID);
	assert.deepEqual(second.scope, ['atproto', POST]);
	assert.ok(second.issuedAt > first.issuedAt);
});
