// Runs the built package in real workerd (through Miniflare): two Workers in separate isolates
// share one local D1 database. `pnpm build` must have run.
// Miniflare's D1 is the real D1 code on a local SQLite file: one location, no replicas, no
// network between Worker and database.
import './support/register.mjs';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, before, test } from 'node:test';
import { Miniflare } from 'miniflare';
import { build } from 'tsdown';

const here = path.dirname(fileURLToPath(import.meta.url));
const out = mkdtempSync(path.join(tmpdir(), 'atproto-oauth-workerd-'));
const stub = path.join(here, 'workerd/app-env.mjs');
const DID = 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa';
let mf, a, b, as, unbound;

before(async () => {
	await build({
		config: false, logLevel: 'silent',
		entry: [path.join(here, 'workerd/worker.mjs'), path.join(here, 'workerd/authorization-server.mjs')],
		outDir: out, format: 'esm', dts: false, platform: 'neutral', clean: false,
		alias: { '$app/env': stub, '$app/server': stub },
		deps: { alwaysBundle: [/.*/], onlyBundle: false },
		inputOptions: { resolve: { conditionNames: ['workerd', 'worker', 'browser', 'import', 'default'] } }
	});
	const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
	const clientKey = JSON.stringify({ ...(await crypto.subtle.exportKey('jwk', pair.privateKey)), kid: 'test-key', alg: 'ES256' });
	const common = {
		// Declared explicitly: the library imports `cloudflare:workers` dynamically, which
		// Miniflare's automatic module discovery refuses.
		modules: [{ type: 'ESModule', path: 'worker.js', contents: readFileSync(path.join(out, 'worker.js'), 'utf8') }],
		compatibilityDate: '2025-12-25', compatibilityFlags: ['nodejs_compat_v2'],
		kvNamespaces: ['OAUTH_STATES'], serviceBindings: { AS: 'as' },
		bindings: { LEASE_MS: '6000', CLIENT_KEY: clientKey }
	};
	mf = new Miniflare({
		workers: [
			{ ...common, name: 'a', d1Databases: { OAUTH_DB: 'oauth-db', APP_DB: 'app-db' } },
			{ ...common, name: 'b', d1Databases: { OAUTH_DB: 'oauth-db', APP_DB: 'app-db' } },
			{ ...common, name: 'unbound' },
			{ name: 'as', compatibilityDate: '2025-12-25', bindings: { DELAY_MS: '150' },
				modules: [{ type: 'ESModule', path: 'as.js', contents: readFileSync(path.join(out, 'authorization-server.js'), 'utf8') }] }
		]
	});
	[a, b, as, unbound] = await Promise.all(['a', 'b', 'as', 'unbound'].map((name) => mf.getWorker(name)));
});
after(async () => {
	await mf?.dispose();
	rmSync(out, { recursive: true, force: true });
});

const get = async (worker, url) => (await worker.fetch(`https://app.example.com${url}`)).json();
const stats = () => get(as, '/test/stats');

test('workerd: failures of setup are named: no table, no binding, a replica session', async () => {
	const unmigrated = await get(a, '/restore');
	assert.equal(unmigrated.error, 'D1SessionSchemaError', JSON.stringify(unmigrated));
	const missing = await get(unbound, '/restore');
	assert.equal(missing.error, 'CloudflareD1BindingError', JSON.stringify(missing));
	assert.equal(missing.binding, 'OAUTH_DB');
	assert.equal((await get(unbound, '/grant')).error, 'CloudflareD1BindingError');
	assert.deepEqual(await get(a, '/migrate'), { ok: true });
	assert.deepEqual(await get(b, '/migrate'), { ok: true }, 'the migration can run twice');
	const replica = await get(a, '/replica');
	assert.equal(replica.error, 'TypeError', JSON.stringify(replica));
	assert.match(replica.message, /withSession/);
	assert.equal((await get(a, '/restore')).session, null);
});

test('workerd: two isolates share one consistent session, usable at the PDS', async () => {
	const seeded = await get(a, `/seed?expiresAt=${Date.now() + 3600_000}`);
	const fromA = await get(a, '/restore');
	assert.equal((await stats()).issuerRequests, 1);
	const fromB = await get(b, '/restore');
	assert.equal((await stats()).issuerRequests, 1, 'cold isolate uses public metadata from app D1');
	assert.notEqual(fromA.isolate, fromB.isolate, 'the two Workers must be separate isolates');
	assert.equal(seeded.isolate, fromA.isolate);
	assert.ok(fromA.session.access, JSON.stringify(fromA));
	assert.deepEqual(fromA.session, fromB.session);
	assert.equal(fromA.ping, 200);
	assert.equal(fromB.ping, 200);
	const s = await stats();
	assert.equal(s.tokenRequests, 0, 'a fresh token is not refreshed');
	assert.equal(s.keyMismatches, 0);
});

test('workerd: concurrent refresh from two isolates sends one token request', async () => {
	await get(a, '/seed?expiresAt=0');
	const results = await Promise.all([
		get(a, '/restore'), get(b, '/restore'), get(a, '/restore'), get(b, '/restore'),
		get(b, '/restore'), get(a, '/restore')
	]);
	const s = await stats();
	assert.equal(s.tokenRequests, 1);
	assert.equal(s.issuerRequests, 1, 'expiry refresh verifies issuer over the network');
	assert.equal(s.refreshes, 1);
	assert.equal(s.replays, 0);
	assert.ok(s.nonceChallenges >= 1, 'the token request was first refused for its nonce and repeated');
	assert.equal(s.alive, true);
	for (const result of results) {
		assert.equal(result.session?.refresh, s.current, JSON.stringify(result));
		assert.equal(result.ping, 200);
	}
});

test('workerd: forced refreshes from both isolates rotate in turn and never replay', async () => {
	await get(a, `/seed?expiresAt=${Date.now() + 3600_000}`);
	await Promise.all([get(a, '/restore?force'), get(b, '/restore?force'), get(b, '/restore?force')]);
	const s = await stats();
	assert.equal(s.tokenRequests, 3);
	assert.ok(s.issuerRequests >= 6, 'forced refresh verifies issuer and bypasses cache on restore');
	assert.equal(s.refreshes, 3);
	assert.equal(s.replays, 0);
	assert.equal((await get(a, '/restore')).session.refresh, s.current);
});

test('workerd: a crashed holder’s whole lease is waited out, then the refresh succeeds and the old holder is refused', async () => {
	await get(a, '/seed?expiresAt=0');
	const held = await get(a, '/hold?ms=3000');
	assert.equal(held.exclusive, true, JSON.stringify(held));
	assert.ok(held.left > 1500 && held.left <= 2000, `${held.left} ms of a 3 s lease are for the token request`);
	assert.equal((await get(b, '/row')).row.locked, 1);
	const started = Date.now();
	const restored = await get(b, '/restore');
	assert.ok(Date.now() - started >= 2500, 'the other isolate waited for the lease to end');
	const s = await stats();
	assert.equal(s.refreshes, 1);
	assert.equal(restored.session?.refresh, s.current, JSON.stringify(restored));
	assert.equal(restored.ping, 200);
	const stale = await get(a, `/stale-write?id=${held.id}`);
	assert.equal(stale.error, 'SessionLockError');
	assert.equal(stale.reason, 'lease_lost');
	assert.equal((await get(a, '/restore')).session.refresh, s.current);
	assert.equal((await stats()).replays, 0);
});

test('workerd: grant info, columns, pruning and deletion are seen by the other isolate at once', async () => {
	const before = Date.now();
	await get(a, `/seed?expiresAt=${before + 3600_000}`);
	const { grant } = await get(b, '/grant');
	assert.equal(grant.did, DID);
	assert.equal(grant.confidential, true);
	assert.ok(Date.parse(grant.estimate.usableUntil) > Date.now() + 89 * 86400_000);
	const { row } = await get(b, '/row');
	assert.equal(row.issuer, 'https://as.example.com');
	assert.equal(row.confidential, 1);
	assert.equal(row.issued_at, Date.parse(grant.issuedAt));
	assert.equal(row.access_token_expires_at, before + 3600_000);
	assert.equal(row.locked, 0);
	assert.ok(Math.abs(row.written_at - row.now) < 5000, 'written_at is the database’s clock, in milliseconds');
	assert.ok(Math.abs(row.now - Date.now()) < 5000);
	assert.deepEqual(await get(b, '/prune'), { deleted: 0 });
	await get(a, '/age?days=401');
	assert.deepEqual(await get(b, '/prune'), { deleted: 1 });
	assert.equal((await get(a, '/restore')).session, null);
	await get(a, `/seed?expiresAt=${Date.now() + 3600_000}`);
	await get(b, '/delete');
	assert.equal((await get(a, '/restore')).session, null);
	assert.equal((await get(a, '/grant')).grant, null);
	assert.equal((await get(a, '/row')).row, null);
});

// `vite dev` and `vite preview` run the app in Node and reach the local D1 through Wrangler's
// platform proxy, which is what Miniflare's getBindings() returns.
test('vite dev: the store works from Node on the platform proxy’s D1 binding', async () => {
	const env = await mf.getBindings('a');
	const previous = globalThis.__sveltekit_cloudflare_platform;
	globalThis.__sveltekit_cloudflare_platform = { env };
	globalThis.authTest = { event: { platform: undefined } };
	try {
		const { cloudflareD1Sessions } = await import('../src/server/stores/cloudflare.ts');
		const store = cloudflareD1Sessions('OAUTH_DB', { waitMs: 0 })();
		assert.ok(store, 'the binding was found and accepted as the primary');
		const coordinator = store[Symbol.for('svelte-atproto.session-coordinator')];
		const session = { tokenSet: { sub: DID, iss: 'https://as.example.com', access_token: 'TEST-ONLY-a', refresh_token: 'TEST-ONLY-dev', expires_at: Date.now() + 3600_000 } };
		const lease = await coordinator.begin(DID);
		await assert.rejects(coordinator.begin(DID), (e) => e.reason === 'busy');
		await lease.set(session);
		assert.deepEqual(await store.get(DID), session);
		// The Worker sees what the dev server wrote: one database.
		assert.equal((await get(b, '/row')).row.issuer, 'https://as.example.com');
		await store.delete(DID);
		assert.equal((await get(b, '/row')).row, null);
		assert.throws(() => cloudflareD1Sessions(env.OAUTH_DB.withSession()), /withSession/);
	} finally {
		globalThis.__sveltekit_cloudflare_platform = previous;
	}
});
