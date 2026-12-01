// Runs the built package in real workerd (through Miniflare): two Workers in separate isolates
// share one Durable Object namespace. `pnpm build` must have run.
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
let mf, a, b, as;

before(async () => {
	await build({
		config: false, logLevel: 'silent', entry: [path.join(here, 'workerd/worker.mjs')],
		outDir: out, format: 'esm', dts: false, platform: 'neutral', clean: false,
		alias: { '$app/env': stub, '$app/server': stub },
		deps: { alwaysBundle: [/.*/], onlyBundle: false },
		inputOptions: { resolve: { conditionNames: ['workerd', 'worker', 'browser', 'import', 'default'] } }
	});
	const script = readFileSync(path.join(out, 'worker.js'), 'utf8');
	const common = {
		// Declared explicitly: the library imports `cloudflare:workers` dynamically, which
		// Miniflare's automatic module discovery refuses.
		modules: [{ type: 'ESModule', path: 'worker.js', contents: script }],
		compatibilityDate: '2025-12-25', compatibilityFlags: ['nodejs_compat_v2'],
		kvNamespaces: ['OAUTH_STATES'], serviceBindings: { AS: 'as' }, bindings: { LEASE_MS: '6000' }
	};
	mf = new Miniflare({
		workers: [
			{ ...common, name: 'a', durableObjects: { OAUTH_SESSION_STORE: { className: 'OAuthSessionStore', useSQLite: true } } },
			{ ...common, name: 'b', durableObjects: { OAUTH_SESSION_STORE: { className: 'OAuthSessionStore', scriptName: 'a' } } },
			{ name: 'as', modules: true, compatibilityDate: '2025-12-25', bindings: { DELAY_MS: '150' },
				script: readFileSync(path.join(here, 'workerd/authorization-server.mjs'), 'utf8') }
		]
	});
	[a, b, as] = await Promise.all(['a', 'b', 'as'].map((name) => mf.getWorker(name)));
});
after(async () => {
	await mf?.dispose();
	rmSync(out, { recursive: true, force: true });
});

const get = async (worker, url) => (await worker.fetch(`https://app.example.com${url}`)).json();
const stats = () => get(as, '/test/stats');

test('workerd: two isolates share one consistent session', async () => {
	const seeded = await get(a, `/seed?expiresAt=${Date.now() + 3600_000}`);
	const [fromA, fromB] = await Promise.all([get(a, '/restore'), get(b, '/restore')]);
	assert.notEqual(fromA.isolate, fromB.isolate, 'the two Workers must be separate isolates');
	assert.equal(seeded.isolate, fromA.isolate);
	assert.ok(fromA.session.access);
	assert.deepEqual(fromA.session, fromB.session);
	assert.equal((await stats()).tokenRequests, 0, 'a fresh token is not refreshed');
});

test('workerd: concurrent refresh from two isolates sends one token request', async () => {
	await get(a, '/seed?expiresAt=0');
	const results = await Promise.all([
		get(a, '/restore'), get(b, '/restore'), get(a, '/restore'), get(b, '/restore'),
		get(b, '/restore'), get(a, '/restore')
	]);
	const s = await stats();
	assert.equal(s.tokenRequests, 1);
	assert.equal(s.replays, 0);
	assert.equal(s.alive, true);
	for (const result of results) assert.equal(result.session?.refresh, s.current, JSON.stringify(result));
});

test('workerd: forced refreshes from both isolates rotate in turn and never replay', async () => {
	await get(a, `/seed?expiresAt=${Date.now() + 3600_000}`);
	await Promise.all([get(a, '/restore?force'), get(b, '/restore?force'), get(b, '/restore?force')]);
	const s = await stats();
	assert.equal(s.tokenRequests, 3);
	assert.equal(s.refreshes, 3);
	assert.equal(s.replays, 0);
	assert.equal((await get(a, '/restore')).session.refresh, s.current);
});

test('workerd: a holder that crashed is taken over after its lease and fenced out', async () => {
	await get(a, '/seed?expiresAt=0');
	const held = await get(a, '/hold?ms=1000');
	assert.equal(held.reply.status, 'granted');
	const started = Date.now();
	const restored = await get(b, '/restore');
	assert.ok(Date.now() - started >= 700, 'the other isolate waited for the lease to expire');
	const s = await stats();
	assert.equal(restored.session.refresh, s.current);
	assert.deepEqual(await get(a, `/stale-write?lease=${held.lease}`), { error: 'lease_lost' });
	assert.equal((await get(a, '/restore')).session.refresh, s.current);
});

test('workerd: grant info and deletion are seen by the other isolate at once', async () => {
	await get(a, `/seed?expiresAt=${Date.now() + 3600_000}`);
	const { grant } = await get(b, '/grant');
	assert.equal(grant.did, 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa');
	assert.equal(grant.confidential, false);
	assert.ok(Date.parse(grant.estimate.usableUntil) > Date.now() + 13 * 86400_000);
	await get(b, '/delete');
	assert.equal((await get(a, '/restore')).session, null);
	assert.equal((await get(a, '/grant')).grant, null);
});
