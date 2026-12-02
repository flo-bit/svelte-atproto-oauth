import './support/register.mjs';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { registerHooks } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { nodeRuntime, DID, event } from './support/runtime.mjs';
import { setSvelteEnv } from './support/svelte-environment.mjs';

const { resolveConfig } = await import('../src/server/config.ts');
const { createAtprotoAuth } = await import('../src/server/index.ts');
const { readThroughCache } = await import('../src/helper/index.ts');
const { loadBskyProfile, loadBskyProfiles } = await import('../src/bsky/index.ts');

function mockKV() {
	const data = new Map();
	const puts = [];
	return {
		data,
		puts,
		async get(key, type) {
			assert.equal(type, 'text');
			return data.has(key) ? data.get(key) : null;
		},
		async put(key, value, options) {
			puts.push({ key, value, options });
			data.set(key, value);
		},
		async delete(key) {
			data.delete(key);
		},
		async list({ cursor } = {}) {
			const keys = [...data.keys()];
			const start = cursor ? Number(cursor) : 0;
			const page = keys.slice(start, start + 2);
			const next = start + page.length;
			return {
				keys: page.map((name) => ({ name })),
				list_complete: next >= keys.length,
				cursor: next < keys.length ? String(next) : undefined
			};
		}
	};
}

let caseId = 0;
async function freshCloudflareModule() {
	return import(`../src/server/stores/cloudflare.ts?case=${++caseId}`);
}

const mockWorkersUrl = 'data:text/javascript,' + encodeURIComponent(`
export const env = new Proxy({}, {
	get(_, prop) {
		const backing = globalThis.__testWorkersEnv;
		if (backing === 'throw') throw new Error('Cannot access cloudflare:workers in a prerenderable route');
		return backing?.[prop];
	}
});
`);

registerHooks({
	resolve(specifier, context, next) {
		if (specifier === 'cloudflare:workers' && globalThis.__testEnableWorkersModule) {
			return { url: mockWorkersUrl, shortCircuit: true };
		}
		return next(specifier, context);
	}
});

function withEnvState(fn) {
	return async () => {
		const prevProxy = globalThis.__sveltekit_cloudflare_platform;
		const prevWorkers = globalThis.__testWorkersEnv;
		const prevEnabled = globalThis.__testEnableWorkersModule;
		const prevAuthTest = globalThis.authTest;
		try {
			await fn();
		} finally {
			setSvelteEnv({ dev: true, building: false });
			globalThis.__sveltekit_cloudflare_platform = prevProxy;
			globalThis.__testWorkersEnv = prevWorkers;
			globalThis.__testEnableWorkersModule = prevEnabled;
			globalThis.authTest = prevAuthTest;
		}
	};
}

test('Kit 2: cloudflareKV(name) resolves from event.platform.env with ttl and clear pagination', withEnvState(async () => {
	setSvelteEnv({ dev: false });
	const kv = mockKV();
	const reqEvent = event();
	reqEvent.platform = { env: { OAUTH_SESSIONS: kv } };
	globalThis.authTest = { event: reqEvent };

	const { cloudflareKV } = await freshCloudflareModule();
	const store = cloudflareKV('OAUTH_SESSIONS', { ttl: 600 })();
	assert.ok(store);

	await store.set('k1', { a: 1 });
	await store.set('k2', { a: 2 });
	await store.set('k3', { a: 3 });
	assert.deepEqual(await store.get('k1'), { a: 1 });
	assert.equal(kv.puts[0].options?.expirationTtl, 600);

	await store.delete('k2');
	assert.equal(await store.get('k2'), undefined);

	await store.clear();
	assert.equal(kv.data.size, 0);
}));

test('Kit 3 workerd: cloudflareKV(name) resolves from cloudflare:workers when event.platform is absent', withEnvState(async () => {
	setSvelteEnv({ dev: false });
	const kv = mockKV();
	globalThis.__testEnableWorkersModule = true;
	globalThis.__testWorkersEnv = { OAUTH_SESSIONS: kv };
	// Simulate Kit 3 request event with no platform property.
	globalThis.authTest = { event: event() };

	const { cloudflareKV } = await freshCloudflareModule();
	const factory = cloudflareKV('OAUTH_SESSIONS');

	// First call loads cloudflare:workers lazily on store operation.
	const firstStore = factory();
	assert.ok(firstStore);
	await firstStore.set('did:plc:abc', { ok: true });
	assert.equal(kv.data.get('did:plc:abc'), JSON.stringify({ ok: true }));

	// Subsequent call resolves synchronously from the cached env reference,
	// even if called outside a SvelteKit request context.
	globalThis.authTest = {
		get event() {
			throw new Error('Cannot call getRequestEvent outside request');
		}
	};
	const secondStore = factory();
	assert.ok(secondStore);
	assert.deepEqual(await secondStore.get('did:plc:abc'), { ok: true });

	// Env proxy stays live per request (switching the backing binding takes effect immediately).
	const kv2 = mockKV();
	globalThis.__testWorkersEnv = { OAUTH_SESSIONS: kv2 };
	assert.equal(await factory().get('did:plc:abc'), undefined);
	await factory().set('did:plc:def', { ok: 2 });
	assert.equal(kv2.data.get('did:plc:def'), JSON.stringify({ ok: 2 }));
}));

test('Kit 3 vite dev/preview: cloudflareKV(name) resolves from adapter platform proxy', withEnvState(async () => {
	setSvelteEnv({ dev: true });
	const kv = mockKV();
	globalThis.authTest = { event: event() };
	globalThis.__sveltekit_cloudflare_platform = { env: { OAUTH_SESSIONS: kv } };

	const { cloudflareKV } = await freshCloudflareModule();
	const store = cloudflareKV('OAUTH_SESSIONS')();
	assert.ok(store);
	await store.set('dev-key', { dev: true });
	assert.deepEqual(await store.get('dev-key'), { dev: true });
}));

test('dev mode: missing named binding returns undefined and falls back to memory', withEnvState(async () => {
	setSvelteEnv({ dev: true });
	globalThis.authTest = { event: event() };
	globalThis.__sveltekit_cloudflare_platform = undefined;

	const { cloudflareKV } = await freshCloudflareModule();
	assert.equal(cloudflareKV('OAUTH_SESSIONS')(), undefined);

	const config = resolveConfig({
		cookieSecret: 'TEST-ONLY-secret',
		sessions: cloudflareKV('OAUTH_SESSIONS'),
		states: cloudflareKV('OAUTH_STATES', { ttl: 600 })
	});
	const sessions = config.resolveSessions();
	await sessions.set('k', { v: 1 });
	assert.deepEqual(await sessions.get('k'), { v: 1 });
}));

test('outside dev: missing named binding logs once and rejects with CloudflareKVBindingError', withEnvState(async () => {
	setSvelteEnv({ dev: false });
	globalThis.authTest = { event: event() };
	globalThis.__sveltekit_cloudflare_platform = undefined;
	globalThis.__testEnableWorkersModule = false;

	const errors = [];
	const origError = console.error;
	console.error = (...args) => errors.push(args.join(' '));
	try {
		const { cloudflareKV, CloudflareKVBindingError } = await freshCloudflareModule();
		const factory = cloudflareKV('MISSING_KV');

		// Creating the store handle does not throw (e.g. metadata/jwks can still load),
		// but any read/write rejects loudly instead of falling back to memory.
		const store = factory();
		assert.ok(store);
		await assert.rejects(store.get('k'), (err) => {
			assert.ok(err instanceof CloudflareKVBindingError);
			assert.equal(err.bindingName, 'MISSING_KV');
			return true;
		});
		await assert.rejects(store.set('k', { a: 1 }), CloudflareKVBindingError);
		await assert.rejects(store.delete('k'), CloudflareKVBindingError);
		await assert.rejects(store.clear(), CloudflareKVBindingError);

		assert.equal(errors.length, 1);
		assert.match(errors[0], /MISSING_KV/);
	} finally {
		console.error = origError;
	}
}));

test('prerender/build: building skips KV bindings cleanly with no errors or log noise', withEnvState(async () => {
	setSvelteEnv({ dev: false, building: true });
	globalThis.__testEnableWorkersModule = true;
	globalThis.__testWorkersEnv = 'throw';
	globalThis.authTest = {
		get event() {
			throw new Error('no request event during build');
		}
	};

	const errors = [];
	const origError = console.error;
	console.error = (...args) => errors.push(args.join(' '));
	try {
		const { cloudflareKV } = await freshCloudflareModule();
		assert.equal(cloudflareKV('PROFILE_CACHE')(), undefined);

		let loads = 0;
		const val = await readThroughCache(cloudflareKV('PROFILE_CACHE'), 'k', async () => {
			loads++;
			return { ok: true };
		});
		assert.deepEqual(val, { ok: true });
		assert.equal(loads, 1);
		assert.equal(errors.length, 0);
	} finally {
		console.error = origError;
	}
}));

test('runtime throwing cloudflare:workers env proxy rejects with CloudflareKVBindingError (not raw proxy error)', withEnvState(async () => {
	setSvelteEnv({ dev: false, building: false });
	globalThis.__testEnableWorkersModule = true;
	globalThis.__testWorkersEnv = 'throw';
	globalThis.authTest = {
		get event() {
			throw new Error('no request event');
		}
	};

	const errors = [];
	const origError = console.error;
	console.error = (...args) => errors.push(args.join(' '));
	try {
		const { cloudflareKV, CloudflareKVBindingError } = await freshCloudflareModule();
		const factory = cloudflareKV('OAUTH_SESSIONS');
		assert.equal(typeof factory, 'function');
		const store = factory();
		await assert.rejects(store.get('k'), CloudflareKVBindingError);
		assert.equal(errors.length, 1);
	} finally {
		console.error = origError;
	}
}));

test('missing cache binding outside dev logs once without per-call or per-profile spam', withEnvState(async () => {
	setSvelteEnv({ dev: false, building: false });
	globalThis.authTest = { event: event() };
	globalThis.__sveltekit_cloudflare_platform = undefined;
	globalThis.__testEnableWorkersModule = false;

	const errors = [];
	const origError = console.error;
	console.error = (...args) => errors.push(args.join(' '));
	try {
		const { cloudflareKV } = await freshCloudflareModule();
		const val = await readThroughCache(cloudflareKV('MISSING_CACHE'), 'k', async () => ({ v: 1 }));
		assert.deepEqual(val, { v: 1 });

		const did2 = 'did:plc:bbbbbbbbbbbbbbbbbbbbbbbb';
		const profiles = await loadBskyProfiles([DID, did2], {
			cache: cloudflareKV('MISSING_CACHE'),
			fetch: async () =>
				Response.json({
					profiles: [
						{ did: DID, handle: 'alice.test' },
						{ did: did2, handle: 'bob.test' }
					]
				})
		});
		assert.equal(profiles[DID]?.handle, 'alice.test');
		assert.equal(profiles[did2]?.handle, 'bob.test');
		await new Promise((r) => setTimeout(r, 10));

		assert.equal(errors.length, 1, `Expected single warning, got:\n${errors.join('\n')}`);
		assert.match(errors[0], /MISSING_CACHE/);
	} finally {
		console.error = origError;
	}
}));

test('resolveConfig: custom factory returning undefined falls back in dev and throws outside dev', withEnvState(async () => {
	setSvelteEnv({ dev: true });
	const devConfig = resolveConfig({
		cookieSecret: 'TEST-ONLY-secret',
		sessions: () => undefined
	});
	assert.ok(devConfig.resolveSessions());

	setSvelteEnv({ dev: false });
	const errors = [];
	const origError = console.error;
	console.error = (...args) => errors.push(args.join(' '));
	try {
		const prodConfig = resolveConfig({
			cookieSecret: 'TEST-ONLY-secret',
			sessions: () => undefined,
			states: () => null
		});
		assert.throws(() => prodConfig.resolveSessions(), /sessions store factory returned undefined outside dev/);
		assert.throws(() => prodConfig.resolveStates(), /states store factory returned undefined outside dev/);
		assert.equal(errors.length, 2);

		// Omitting sessions/states still explicitly uses the default in-memory stores.
		const defaultMem = resolveConfig({ cookieSecret: 'TEST-ONLY-secret' });
		assert.ok(defaultMem.resolveSessions());
		assert.ok(defaultMem.resolveStates());
	} finally {
		console.error = origError;
	}
}));

test('direct cloudflareKV(namespace) wraps binding and rejects invalid values', withEnvState(async () => {
	const { cloudflareKV } = await freshCloudflareModule();
	const kv = mockKV();
	const store = cloudflareKV(kv);
	await store.set('x', { hello: 'world' });
	assert.deepEqual(await store.get('x'), { hello: 'world' });
	assert.equal(kv.puts[0].options, undefined);

	assert.throws(() => cloudflareKV(undefined), TypeError);
	assert.throws(() => cloudflareKV({}), TypeError);
}));

test('full OAuth login + restore uses KV via cloudflare:workers in Kit 3 mode', withEnvState(async () => {
	setSvelteEnv({ dev: false });
	const sessionsKV = mockKV();
	const statesKV = mockKV();
	globalThis.__testEnableWorkersModule = true;
	globalThis.__testWorkersEnv = {
		OAUTH_SESSIONS: sessionsKV,
		OAUTH_STATES: statesKV
	};

	const t = nodeRuntime();
	const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
		'sign',
		'verify'
	]);
	const jwk = {
		...(await crypto.subtle.exportKey('jwk', pair.privateKey)),
		kid: 'test-key',
		alg: 'ES256'
	};

	const { cloudflareKV } = await freshCloudflareModule();
	const auth = createAtprotoAuth({
		origin: 'https://client.example.com',
		cookieSecret: 'TEST-ONLY-secret',
		clientAssertionKey: JSON.stringify(jwk),
		sessions: cloudflareKV('OAUTH_SESSIONS'),
		states: cloudflareKV('OAUTH_STATES', { ttl: 600 })
	});

	await auth.api.startLogin({ handle: 'test.example.com' });
	assert.equal(statesKV.data.size, 1, 'OAuth state must be written to KV');
	const stateId = [...statesKV.data.keys()][0];
	assert.equal(statesKV.puts[0].options?.expirationTtl, 600);

	t.tokens.set(`code-${stateId}`, { scope: 'atproto', did: DID });
	t.event.url = new URL(
		`https://client.example.com/oauth/callback?state=${stateId}&iss=https://as.example.com&code=code-${stateId}`
	);
	await assert.rejects(auth.handlers.callback(t.event), (e) => e.status === 303 && e.location === '/');

	assert.equal(sessionsKV.data.size, 1, 'OAuth session must be written to KV');
	assert.ok(sessionsKV.data.has(DID));

	// Simulate a completely separate isolate (fresh auth instance, no shared memory)
	// with the same KV backing and the browser's signed session cookie.
	const secondAuth = createAtprotoAuth({
		origin: 'https://client.example.com',
		cookieSecret: 'TEST-ONLY-secret',
		clientAssertionKey: JSON.stringify(jwk),
		sessions: cloudflareKV('OAUTH_SESSIONS'),
		states: cloudflareKV('OAUTH_STATES', { ttl: 600 })
	});
	const nextEvent = event('/dashboard');
	nextEvent.cookies.set('did', t.event.cookies.get('did'));
	t.event = nextEvent;
	await secondAuth.handle({
		event: nextEvent,
		resolve: () => new Response('ok')
	});
	assert.equal(nextEvent.locals.did, DID);
	assert.ok(nextEvent.locals.session);
}));

test('readThroughCache and bsky profile helpers accept cloudflareKV(name) factories directly', withEnvState(async () => {
	setSvelteEnv({ dev: false });
	const cacheKV = mockKV();
	globalThis.__testEnableWorkersModule = true;
	globalThis.__testWorkersEnv = { PROFILE_CACHE: cacheKV };
	globalThis.authTest = { event: event() };

	const { cloudflareKV } = await freshCloudflareModule();
	let loads = 0;
	const first = await readThroughCache(cloudflareKV('PROFILE_CACHE'), 'k', async () => {
		loads++;
		return { cached: true };
	});
	assert.deepEqual(first, { cached: true });
	// Wait for fire-and-forget cache write to flush.
	await new Promise((r) => setTimeout(r, 10));
	const second = await readThroughCache(cloudflareKV('PROFILE_CACHE'), 'k', async () => {
		loads++;
		return { cached: false };
	});
	assert.deepEqual(second, { cached: true });
	assert.equal(loads, 1);

	let profileFetches = 0;
	const fetchStub = async () => {
		profileFetches++;
		return Response.json({ did: DID, handle: 'alice.test', displayName: 'Alice' });
	};
	const p1 = await loadBskyProfile(DID, {
		cache: cloudflareKV('PROFILE_CACHE'),
		fetch: fetchStub
	});
	assert.equal(p1?.handle, 'alice.test');
	await new Promise((r) => setTimeout(r, 10));
	const p2 = await loadBskyProfile(DID, {
		cache: cloudflareKV('PROFILE_CACHE'),
		fetch: fetchStub
	});
	assert.equal(p2?.handle, 'alice.test');
	assert.equal(profileFetches, 1);

	const batched = await loadBskyProfiles([DID], {
		cache: cloudflareKV('PROFILE_CACHE'),
		fetch: fetchStub
	});
	assert.equal(batched[DID]?.handle, 'alice.test');
	assert.equal(profileFetches, 1);
}));

test('built dist has no deprecated $app/environment imports and no static cloudflare:workers imports', () => {
	const distDir = fileURLToPath(new URL('../dist', import.meta.url));
	for (const entry of fs.readdirSync(distDir, { recursive: true })) {
		if (!entry.endsWith('.mjs')) continue;
		const content = fs.readFileSync(path.join(distDir, entry), 'utf8');
		assert.doesNotMatch(content, /['"]\$app\/environment['"]/, `${entry} still imports $app/environment`);
		assert.doesNotMatch(
			content,
			/import\s+[^('"]*['"]cloudflare:workers['"]/,
			`${entry} has a static cloudflare:workers import`
		);
	}
});

// ---- cloudflareD1Sessions: the same binding lookup, for the D1 session store ----

const { fakeD1, fakeD1Session } = await import('./support/d1.mjs');
const { SESSION_COORDINATOR } = await import('../src/server/session-lock.ts');
const { d1SessionSchema } = await import('../src/server/stores/d1.ts');
const D1_SESSION = { tokenSet: { sub: DID, iss: 'https://as.example.com', refresh_token: 'TEST-ONLY-r', expires_at: Date.now() + 3600_000 } };
const migrated = () => {
	const db = fakeD1();
	db.sqlite.exec(d1SessionSchema());
	return db;
};

test('cloudflareD1Sessions(name) resolves from event.platform.env (Kit 2) and cloudflare:workers (Kit 3)', withEnvState(async () => {
	setSvelteEnv({ dev: false });
	globalThis.__sveltekit_cloudflare_platform = undefined;
	const kit2 = migrated();
	const reqEvent = event();
	reqEvent.platform = { env: { OAUTH_DB: kit2 } };
	globalThis.authTest = { event: reqEvent };
	const first = await freshCloudflareModule();
	const store = first.cloudflareD1Sessions('OAUTH_DB')();
	assert.equal(typeof store[SESSION_COORDINATOR].begin, 'function', 'a store with its own lock');
	await store.set(DID, D1_SESSION);
	assert.deepEqual(await store.get(DID), D1_SESSION);
	assert.equal(kit2.sqlite.prepare('SELECT count(*) AS n FROM oauth_sessions').get().n, 1);

	const kit3 = migrated();
	globalThis.__testEnableWorkersModule = true;
	globalThis.__testWorkersEnv = { OAUTH_DB: kit3 };
	globalThis.authTest = { event: event() };
	const second = await freshCloudflareModule();
	const lazy = second.cloudflareD1Sessions('OAUTH_DB', { table: 'oauth_sessions' })();
	await lazy.set(DID, D1_SESSION);
	assert.equal(kit3.sqlite.prepare('SELECT count(*) AS n FROM oauth_sessions').get().n, 1);
	// A deployed database is never altered: without the migration the error says what is missing.
	globalThis.__testWorkersEnv = { OAUTH_DB: fakeD1() };
	await assert.rejects(second.cloudflareD1Sessions('OAUTH_DB')().get(DID), second.D1SessionSchemaError);
}));

test('cloudflareD1Sessions(name) uses the local D1 of the platform proxy in vite dev and preview, creating the table', withEnvState(async () => {
	for (const devMode of [true, false]) {
		setSvelteEnv({ dev: devMode });
		const local = fakeD1();
		globalThis.authTest = { event: event() };
		globalThis.__sveltekit_cloudflare_platform = { env: { OAUTH_DB: local } };
		const { cloudflareD1Sessions } = await freshCloudflareModule();
		const store = cloudflareD1Sessions('OAUTH_DB')();
		await store.set(DID, D1_SESSION);
		assert.deepEqual(await cloudflareD1Sessions('OAUTH_DB')().get(DID), D1_SESSION);
		assert.equal(local.sqlite.prepare('SELECT count(*) AS n FROM oauth_sessions').get().n, 1, 'stored in the database, not in memory');
		// A second OAuth client with its own table in the same local database gets its table too.
		const other = cloudflareD1Sessions('OAUTH_DB', { table: 'oauth_sessions_other' })();
		await other.set(DID, D1_SESSION);
		assert.equal(local.sqlite.prepare('SELECT count(*) AS n FROM oauth_sessions_other').get().n, 1);
	}
}));

test('cloudflareD1Sessions(name): a missing binding outside dev fails every use with its own error, never falling back to memory', withEnvState(async () => {
	setSvelteEnv({ dev: false });
	globalThis.authTest = { event: event() };
	globalThis.__sveltekit_cloudflare_platform = undefined;
	globalThis.__testEnableWorkersModule = false;
	const errors = [];
	const origError = console.error;
	console.error = (...args) => errors.push(args.join(' '));
	try {
		const { cloudflareD1Sessions, CloudflareD1BindingError } = await freshCloudflareModule();
		const store = cloudflareD1Sessions('OAUTH_DB')();
		const missing = (e) => e instanceof CloudflareD1BindingError && e.bindingName === 'OAUTH_DB';
		await assert.rejects(store.get(DID), missing);
		await assert.rejects(store.set(DID, D1_SESSION), missing);
		await assert.rejects(store.delete(DID), missing);
		await assert.rejects(store[SESSION_COORDINATOR].begin(DID), missing, 'not reported as a busy or unavailable lock');
		// Through the library: the app's own call sees the same error.
		nodeRuntime();
		globalThis.authTest.event = event();
		const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
		const jwk = { ...(await crypto.subtle.exportKey('jwk', pair.privateKey)), kid: 'test-key', alg: 'ES256' };
		const auth = createAtprotoAuth({ cookieSecret: 'TEST-ONLY-secret', origin: 'https://client.example.com', clientAssertionKey: JSON.stringify(jwk), sessions: cloudflareD1Sessions('OAUTH_DB') });
		await assert.rejects(auth.api.getGrantInfo(DID), missing);
		await assert.rejects(auth.api.restoreSession(DID), missing);
		assert.equal(errors.length, 1, 'logged once');
		assert.match(errors[0], /OAUTH_DB/);
	} finally {
		console.error = origError;
	}
}));

test('cloudflareD1Sessions: dev without a binding warns and uses memory; a KV namespace or a withSession() object is refused', withEnvState(async () => {
	setSvelteEnv({ dev: true });
	globalThis.authTest = { event: event() };
	globalThis.__sveltekit_cloudflare_platform = { env: { OAUTH_DB: mockKV() } };
	const warnings = [];
	const origWarn = console.warn;
	console.warn = (...args) => warnings.push(args.join(' '));
	try {
		const { cloudflareD1Sessions } = await freshCloudflareModule();
		assert.equal(cloudflareD1Sessions('OAUTH_DB')(), undefined, 'a binding of another kind is not a database');
		assert.equal(cloudflareD1Sessions('OAUTH_DB')(), undefined);
		assert.equal(warnings.length, 1);
		assert.match(warnings[0], /kept in memory/);
		setSvelteEnv({ building: true });
		assert.equal(cloudflareD1Sessions('OTHER_DB')(), undefined);
		assert.equal(warnings.length, 1, 'quiet during the build');
		assert.throws(() => cloudflareD1Sessions(mockKV()), TypeError);
		const db = migrated();
		await cloudflareD1Sessions(db).set(DID, D1_SESSION);
		assert.throws(() => cloudflareD1Sessions(fakeD1Session(db)), /withSession/, 'refused when created, not at the first query');
	} finally {
		console.warn = origWarn;
	}
}));
