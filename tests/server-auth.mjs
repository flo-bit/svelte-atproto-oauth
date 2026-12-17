import './support/register.mjs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
	nodeRuntime, sessionStore, d1Mode,
	memoryStore,
	DID,
	OTHER_DID,
	POST,
	INCLUDE,
	BLOB,
	event
} from './support/runtime.mjs';
const { createAtprotoAuth } = await import('../src/server/index.ts');
const { resolveConfig } = await import('../src/server/config.ts');
const { createOAuthClient } = await import('../src/server/oauth.ts');
const { restoreSession } = await import('../src/server/session.ts');
const { setSignedCookie } = await import('../src/server/cookie.ts');
const { authorizationSessions } = await import('../src/server/authorization.ts');
const { readSessionCookie } = await import('../src/server/session-cookie.ts');
const secret = 'TEST-ONLY-cookie-secret';
// These steer the run by replacing store.get/set, which a store with its own lock never calls
// (the test would wait forever, or pass without testing anything). tests/d1-sessions.mjs has
// the same cases for that store, driven by failing or delaying its queries instead.
const storeHooksSkipped = d1Mode && 'replaces store methods; see tests/d1-sessions.mjs';
async function setup(scope = ['atproto', POST, INCLUDE, BLOB]) {
	const t = nodeRuntime();
	const sessions = await sessionStore(),
		states = memoryStore();
	const config = { scope, cookieSecret: secret, sessions, states };
	const auth = createAtprotoAuth(config);
	return { t, sessions, states, config, auth };
}
async function callback(ctx, grant, { stateId, error, did = DID } = {}) {
	stateId ??= [...ctx.states.data.keys()].at(-1);
	const code = `code-${stateId}`;
	ctx.t.tokens.set(code, { scope: grant, did });
	const params = new URLSearchParams({
		state: stateId,
		iss: 'https://as.example.com',
		...(error ? { error } : { code })
	});
	ctx.t.event.url = new URL(`https://client.example.com/oauth/callback?${params}`);
	try {
		await ctx.auth.handlers.callback(ctx.t.event);
		assert.fail('Expected redirect');
	} catch (e) {
		assert.equal(e.status, 303, e.message);
		return e.location;
	}
}
async function restore(ctx) {
	const locals = await restoreSession(ctx.t.event, resolveConfig(ctx.config));
	Object.assign(ctx.t.event.locals, locals);
	return locals;
}
async function login(ctx, scope = 'atproto', grant = scope) {
	await ctx.auth.api.startLogin({ handle: 'test.example.com', scope });
	assert.equal(await callback(ctx, grant), '/');
	await restore(ctx);
}

// Give each hook invocation fresh locals, even when the browser keeps its cookies.
async function requestContext(ctx, cookies = ctx.t.event.cookies) {
	ctx.t.event = { ...event(), cookies };
	return ctx.auth.handle({ event: ctx.t.event, resolve: () => ctx.auth.api.getLoginContext() });
}

async function signInContext(ctx, did = DID) {
	ctx.t.did = did;
	await ctx.auth.api.startLogin({ handle: 'test.example.com', scope: 'atproto' });
	assert.equal(await callback(ctx, 'atproto', { did }), '/');
	return requestContext(ctx);
}

test('login context follows hook restoration, not a DID, token or global current account', async () => {
	const ctx = await setup();
	const { api } = ctx.auth;
	ctx.t.event = undefined;
	assert.equal(await api.getLoginContext(), undefined);
	ctx.t.event = event();
	assert.equal(await requestContext(ctx), undefined);
	const first = await signInContext(ctx);
	const browser = ctx.t.event;
	const identity = await readSessionCookie(browser.cookies, resolveConfig(ctx.config));
	assert.deepEqual(Object.keys(first).sort(), ['expiresAt', 'generation']);
	assert.equal(first.expiresAt, identity.expiresAt);
	assert.ok(first.generation && !first.generation.includes(identity.sessionId));
	assert.deepEqual(Object.keys(browser.locals).sort(), ['client', 'did', 'session']);
	assert.deepEqual(Object.keys(api.getSession()).sort(), ['client', 'did', 'session']);
	const count = ctx.t.requests.length;
	assert.deepEqual(await api.getLoginContext(), first);
	assert.equal(ctx.t.requests.length, count);
	assert.equal(await createAtprotoAuth(ctx.config).api.getLoginContext(), undefined);
	await api.getPermissions({ refresh: true });
	assert.deepEqual(await requestContext(ctx), first);
	ctx.t.event = event();
	Object.assign(ctx.t.event.locals, browser.locals);
	assert.equal(await api.getLoginContext(), undefined);
	const other = await signInContext(ctx, OTHER_DID);
	assert.notEqual(other.generation, first.generation);
	ctx.t.event = browser;
	assert.deepEqual(await api.getLoginContext(), first);
	const stale = event().cookies;
	stale.set('did', browser.cookies.get('did'));
	const replacement = await signInContext(ctx);
	assert.notEqual(replacement.generation, first.generation);
	assert.equal(await requestContext(ctx, stale), undefined);
	assert.deepEqual(await requestContext(ctx, browser.cookies), replacement);
	await api.logout();
	assert.equal(await api.getLoginContext(), undefined);
	assert.equal(await requestContext(ctx), undefined);
});

test('login context misses on failed restore and at the exact login deadline', async (t) => {
	const ctx = await setup();
	const first = await signInContext(ctx);
	ctx.sessions.data.get(DID).tokenSet.expires_at = 0;
	ctx.t.tokenError = true;
	assert.equal(await requestContext(ctx), undefined);
	ctx.t.tokenError = false;
	assert.deepEqual(await requestContext(ctx), first);
	t.mock.method(Date, 'now', () => first.expiresAt);
	assert.equal(await ctx.auth.api.getLoginContext(), undefined);
	assert.equal(await requestContext(ctx), undefined);
});

test('existing login requests configured scope; override requests exactly identity', async () => {
	const ctx = await setup();
	await ctx.auth.api.startLogin({ handle: 'test.example.com' });
	assert.equal(
		ctx.t.requests.findLast((r) => r.path === '/par').body.get('scope'),
		['atproto', POST, INCLUDE, BLOB].join(' ')
	);
	await ctx.auth.api.startLogin({
		handle: 'test.example.com',
		scope: 'atproto',
		returnTo: '/compose'
	});
	assert.equal(ctx.t.requests.findLast((r) => r.path === '/par').body.get('scope'), 'atproto');
	assert.equal(await callback(ctx, 'atproto'), '/compose');
	assert.deepEqual(ctx.sessions.data.get(DID).svelteAtproto.requestedScope, ['atproto']);
});
test('undeclared scope and missing identity fail before network calls', async () => {
	const ctx = await setup();
	await assert.rejects(
		ctx.auth.api.startLogin({ handle: 'test.example.com', scope: 'atproto repo:*' }),
		(e) => e.status === 400
	);
	await assert.rejects(ctx.auth.api.startLogin({ scope: 'atproto' }), (e) => e.status === 400);
	assert.equal(ctx.t.requests.length, 0);
});
test('include request and expanded grant remain distinct across restore and refresh', async () => {
	const ctx = await setup();
	await login(ctx, `atproto ${INCLUDE}`, `atproto ${POST}`);
	assert.deepEqual(await ctx.auth.api.getPermissions(), {
		did: DID,
		requestedScope: ['atproto', INCLUDE],
		grantedScope: ['atproto', POST]
	});
	assert.equal(
		await ctx.auth.api.can({ type: 'repo', collection: 'app.example.newRecord', action: 'create' }),
		false
	);
	ctx.t.nextRefreshScope = `atproto ${POST} repo:app.example.newRecord`;
	assert.equal(
		await ctx.auth.api.can(
			{ type: 'repo', collection: 'app.example.newRecord', action: 'create' },
			{ refresh: true }
		),
		true
	);
	assert.deepEqual((await ctx.auth.api.getPermissions()).requestedScope, ['atproto', INCLUDE]);
	assert.ok(
		ctx.t.requests.some((r) => r.path === '/token' && r.body.get('grant_type') === 'refresh_token')
	);
});
test('incremental request retains original include token and binds to the current DID', async () => {
	const ctx = await setup();
	await login(ctx, `atproto ${INCLUDE}`, `atproto ${POST}`);
	await ctx.auth.api.requestPermissions({ scope: BLOB, returnTo: '/attach?draft=1' });
	const state = [...ctx.states.data.values()].at(-1).userState;
	assert.deepEqual(state.requestedScope, ['atproto', INCLUDE, BLOB]);
	assert.equal(state.expectedDid, DID);
	assert.equal(await callback(ctx, `atproto ${POST} ${BLOB}`), '/attach?draft=1');
	await restore(ctx);
	assert.equal(await ctx.auth.api.can({ type: 'blob', mimeType: 'image/png' }), true);
});
test('already granted direct permissions and concrete include requirements skip redirects', async () => {
	const ctx = await setup();
	await login(ctx, `atproto ${INCLUDE}`, `atproto ${POST}`);
	const count = ctx.t.requests.length;
	assert.deepEqual(await ctx.auth.api.requestPermissions({ scope: POST }), { url: null });
	assert.deepEqual(
		await ctx.auth.api.requestPermissions({
			scope: INCLUDE,
			requirements: [{ type: 'repo', collection: 'app.example.post', action: 'create' }]
		}),
		{ url: null }
	);
	assert.equal(ctx.t.requests.length, count);
	assert.ok((await ctx.auth.api.requestPermissions({ scope: INCLUDE })).url);
});
const rpc = 'rpc?aud=did:web:one.example%23svc&lxm=app.example.submit';
const equivalent = 'rpc:app.example.submit?aud=did%3Aweb%3Aone.example%23svc';
const replacement = rpc.replace('one.example', 'two.example');
const otherRpc = rpc.replace('submit', 'read');
const RPC_OTHER = otherRpc;
const lastScope = (ctx) => ctx.t.requests.findLast((r) => r.path === '/par').body.get('scope');
function enableReplay(ctx, scope = ctx.config.scope) {
	Object.assign(ctx.config, { scope, replayGrantedRpc: [rpc, replacement] });
	ctx.auth = createAtprotoAuth(ctx.config);
}

test('RPC replay rejects ambiguous selectors', () => {
	for (const token of [POST, INCLUDE, `${rpc}&lxm=app.example.read`, `${rpc}&unknown=1`,
		rpc.replace('app.example.submit', '*'), 'rpc:app.example.submit?aud=*']) {
		assert.throws(() => resolveConfig({ cookieSecret: secret, replayGrantedRpc: [token] }), /standalone/);
	}
});

test('default replay is unchanged; opt-in filters legacy partial history and previousScope', async () => {
	const ctx = await setup(['atproto', rpc, POST, otherRpc]);
	await login(ctx, `atproto ${rpc} ${otherRpc}`, 'atproto');
	await ctx.auth.api.requestPermissions({ scope: POST });
	assert.equal(lastScope(ctx), `atproto ${rpc} ${otherRpc} ${POST}`);
	const legacyFlow = [...ctx.states.data.keys()].at(-1);
	const retired = createAtprotoAuth({ ...ctx.config, scope: ['atproto', POST, otherRpc] });
	await assert.rejects(retired.api.requestPermissions({ scope: POST }), /not declared/);
	enableReplay(ctx);
	assert.equal(await callback(ctx, `atproto ${rpc} ${POST}`, { stateId: legacyFlow }), '/?error=auth_failed');
	await ctx.auth.api.requestPermissions({ scope: POST, previousScope: [rpc, otherRpc] });
	assert.equal(lastScope(ctx), `atproto ${otherRpc} ${POST}`);
	assert.equal(await callback(ctx, `atproto ${POST}`), '/');
});

test('partial RPC consent needs explicit retry; equivalent grants carry the declared token', async () => {
	const ctx = await setup(['atproto', rpc, POST, BLOB]);
	enableReplay(ctx);
	await login(ctx);
	await ctx.auth.api.requestPermissions({ scope: rpc });
	assert.equal(await callback(ctx, 'atproto'), '/?error=permissions_missing');
	await restore(ctx);
	assert.deepEqual((await ctx.auth.api.getPermissions()).requestedScope, ['atproto']);
	await ctx.auth.api.requestPermissions({ scope: POST });
	assert.equal(lastScope(ctx), `atproto ${POST}`);
	assert.equal(await callback(ctx, `atproto ${POST}`), '/');
	await restore(ctx);
	await ctx.auth.api.requestPermissions({ scope: rpc });
	assert.equal(lastScope(ctx), `atproto ${POST} ${rpc}`);
	assert.equal(await callback(ctx, `atproto ${POST} ${equivalent}`), '/');
	await restore(ctx);
	await ctx.auth.api.requestPermissions({ scope: BLOB });
	assert.equal(lastScope(ctx), `atproto ${POST} ${rpc} ${BLOB}`);
	assert.equal(await callback(ctx, `atproto ${POST} ${BLOB}`), '/?error=auth_failed');
});

test('retirement exempts only the former audience, not other methods or current grants', async () => {
	const ctx = await setup(['atproto', rpc, replacement, otherRpc, POST]);
	await login(ctx, `atproto ${rpc} ${replacement} ${otherRpc}`, `atproto ${equivalent} ${replacement} ${otherRpc}`);
	enableReplay(ctx, ['atproto', replacement, otherRpc, POST]);
	await assert.rejects(ctx.auth.api.requestPermissions({ scope: rpc }), /not declared/);
	for (const retained of [replacement, otherRpc, `${replacement} ${otherRpc}`]) {
		await ctx.auth.api.requestPermissions({ scope: POST });
		assert.equal(lastScope(ctx), `atproto ${replacement} ${otherRpc} ${POST}`);
		assert.equal(await callback(ctx, `atproto ${retained} ${POST}`),
			retained.includes(' ') ? '/' : '/?error=auth_failed');
	}
});

test('an equivalent declaration is still active, and broader grants are never retired', async () => {
	const ctx = await setup(['atproto', rpc, POST]);
	await login(ctx, `atproto ${rpc}`);
	enableReplay(ctx, ['atproto', equivalent, POST]);
	await ctx.auth.api.requestPermissions({ scope: POST });
	assert.equal(lastScope(ctx), `atproto ${equivalent} ${POST}`);
	assert.equal(await callback(ctx, `atproto ${POST}`), '/?error=auth_failed');
	ctx.t.nextRefreshScope = `atproto ${rpc}&lxm=app.example.read`;
	await ctx.auth.api.getPermissions({ refresh: true });
	enableReplay(ctx, ['atproto', POST]);
	await ctx.auth.api.requestPermissions({ scope: POST });
	assert.equal(await callback(ctx, `atproto ${POST}`), '/?error=auth_failed');
});

test('compatible concurrent upgrades can both retire the same RPC', async () => {
	const ctx = await setup(['atproto', rpc, POST, BLOB]);
	await login(ctx, `atproto ${rpc}`);
	enableReplay(ctx, ['atproto', POST, BLOB]);
	await ctx.auth.api.requestPermissions({ scope: POST });
	const first = [...ctx.states.data.keys()].at(-1);
	await ctx.auth.api.requestPermissions({ scope: [POST, BLOB] });
	assert.equal(await callback(ctx, `atproto ${POST}`, { stateId: first }), '/');
	assert.equal(await callback(ctx, `atproto ${POST} ${BLOB}`), '/');
});

test('a retired selector cannot discard a grant expanded from an include', async () => {
	const ctx = await setup(['atproto', INCLUDE, POST]);
	enableReplay(ctx);
	await login(ctx, `atproto ${INCLUDE}`, `atproto ${equivalent}`);
	await ctx.auth.api.requestPermissions({ scope: POST });
	assert.equal(lastScope(ctx), `atproto ${INCLUDE} ${POST}`);
	assert.equal(await callback(ctx, `atproto ${POST}`), '/?error=auth_failed');
});

test('replay rejects pending upgrades after retirement or loss of the carried grant', async () => {
	const ctx = await setup(['atproto', rpc, POST]);
	enableReplay(ctx);
	await login(ctx, `atproto ${rpc}`);
	await ctx.auth.api.requestPermissions({ scope: POST });
	ctx.t.nextRefreshScope = 'atproto';
	await ctx.auth.api.getPermissions({ refresh: true });
	assert.equal(await callback(ctx, `atproto ${rpc} ${POST}`), '/?error=auth_failed');
	await ctx.auth.api.requestPermissions({ scope: rpc });
	enableReplay(ctx, ['atproto', POST]);
	assert.equal(await callback(ctx, `atproto ${rpc}`), '/?error=auth_failed');
	assert.equal(ctx.sessions.data.get(DID).tokenSet.scope, 'atproto');
});

test('a concurrent approval remains protected after a partial grant', async () => {
	const ctx = await setup(['atproto', rpc, POST]);
	enableReplay(ctx);
	await login(ctx, `atproto ${rpc}`, 'atproto');
	await ctx.auth.api.requestPermissions({ scope: POST });
	const early = [...ctx.states.data.keys()].at(-1);
	await ctx.auth.api.requestPermissions({ scope: rpc });
	const competing = [...ctx.states.data.keys()].at(-1);
	await ctx.auth.api.requestPermissions({ scope: rpc });
	assert.equal(await callback(ctx, `atproto ${equivalent}`), '/');
	// Identical requests pass the history check but must still conserve the new grant.
	assert.equal(await callback(ctx, 'atproto', { stateId: competing }), '/?error=auth_failed');
	assert.equal(await callback(ctx, `atproto ${POST}`, { stateId: early }), '/?error=auth_failed');
	assert.equal(ctx.sessions.data.get(DID).tokenSet.scope, `atproto ${equivalent}`);
});

// Exact replay with RSVP's actual direct-intake Space create grant.
const group = 'did:plc:cccccccccccccccccccccccc';
const space = (g = group) =>
	`space:tools.atmo.moderation.intake?authority=${g}&skey=self&collection=tools.atmo.moderation.appeal&collection=tools.atmo.moderation.report&action=create`;
const report = space();
// A PDS may answer with another parameter order and percent-encoding.
const reportGranted = `space:tools.atmo.moderation.intake?action=create&collection=tools.atmo.moderation.report&skey=self&authority=${group.replaceAll(':', '%3A')}&collection=tools.atmo.moderation.appeal`;
const formerGroup = 'did:plc:dddddddddddddddddddddddd';
const formerReport = space(formerGroup);
const formerRpc = 'rpc?aud=did:web:mod.example.com%23atmo_mod&lxm=tools.atmo.moderation.createReport';
function enableScopes(ctx, scope = ctx.config.scope, extra = {}) {
	Object.assign(ctx.config, { scope, replayGrantedScopes: [report, formerReport], ...extra });
	ctx.auth = createAtprotoAuth(ctx.config);
}
const history = (ctx) => ctx.sessions.data.get(DID).svelteAtproto.requestedScope;

test('exact scope replay rejects ambiguous, broad or overlapping selectors', () => {
	for (const token of [INCLUDE, 'atproto', 'transition:generic', `${report} ${POST}`, 'repo:*',
		BLOB, 'rpc:app.example.submit?aud=*', `${POST}&unknown=1`, 'space:', 'space:x?%zz=1', '']) {
		assert.throws(() => resolveConfig({ cookieSecret: secret, replayGrantedScopes: [token] }), /replayGrantedScopes/, token);
	}
	assert.throws(() => resolveConfig({ cookieSecret: secret, replayGrantedRpc: [rpc], replayGrantedScopes: [equivalent] }), /both/);
	assert.throws(() => resolveConfig({ cookieSecret: secret, replayGrantedRpc: [rpc], replayGrantedScopes: [`${rpc}&lxm=app.example.submit`] }), /both/);
	assert.throws(() => resolveConfig({ cookieSecret: secret, scope: ['atproto', report, reportGranted], replayGrantedScopes: [report] }), /more than one/);
	assert.doesNotThrow(() => resolveConfig({ cookieSecret: secret, replayGrantedScopes: [report, POST, rpc] }));
});

test('default login omits exact optional scopes but metadata still declares them', async () => {
	const ctx = await setup(['atproto', POST, report]);
	enableScopes(ctx);
	await ctx.auth.api.startLogin({ handle: 'test.example.com' });
	assert.equal(lastScope(ctx), `atproto ${POST}`);
	assert.ok(createOAuthClient(resolveConfig(ctx.config)).metadata.scope.split(' ').includes(report));
	// An explicit login request is still honoured.
	await ctx.auth.api.startLogin({ handle: 'test.example.com', scope: ['atproto', report] });
	assert.equal(lastScope(ctx), `atproto ${report}`);
	// Callers without the option keep the full default.
	const plain = await setup(['atproto', POST, report]);
	await plain.auth.api.startLogin({ handle: 'test.example.com' });
	assert.equal(lastScope(plain), `atproto ${POST} ${report}`);
});

test('declined or dropped exact scope is asked for only on an explicit retry', async () => {
	const ctx = await setup(['atproto', POST, BLOB, RPC_OTHER, report]);
	enableScopes(ctx);
	await login(ctx, `atproto ${POST}`);
	await ctx.auth.api.requestPermissions({ scope: report });
	assert.equal(lastScope(ctx), `atproto ${POST} ${report}`);
	// Partial consent: other permissions kept, report declined.
	assert.equal(await callback(ctx, `atproto ${POST}`), '/?error=permissions_missing');
	await restore(ctx);
	assert.deepEqual(history(ctx), ['atproto', POST]);
	await ctx.auth.api.requestPermissions({ scope: BLOB });
	assert.equal(lastScope(ctx), `atproto ${POST} ${BLOB}`);
	assert.equal(await callback(ctx, `atproto ${POST} ${BLOB}`), '/');
	await restore(ctx);
	// Explicit retry, granted in another spelling.
	await ctx.auth.api.requestPermissions({ scope: report });
	assert.equal(lastScope(ctx), `atproto ${POST} ${BLOB} ${report}`);
	assert.equal(await callback(ctx, `atproto ${POST} ${BLOB} ${reportGranted}`), '/');
	await restore(ctx);
	assert.deepEqual(history(ctx), ['atproto', POST, BLOB, report]);
	const count = ctx.t.requests.length;
	assert.deepEqual(await ctx.auth.api.requestPermissions({ scope: report }), { url: null });
	assert.equal(ctx.t.requests.length, count);
	// Unrelated upgrade replays the granted report and must keep it.
	await ctx.auth.api.requestPermissions({ scope: RPC_OTHER });
	assert.equal(lastScope(ctx), `atproto ${POST} ${BLOB} ${report} ${RPC_OTHER}`);
	assert.equal(await callback(ctx, `atproto ${POST} ${BLOB} ${RPC_OTHER}`), '/?error=auth_failed');
	await restore(ctx);
	await ctx.auth.api.requestPermissions({ scope: RPC_OTHER });
	assert.equal(await callback(ctx, `atproto ${POST} ${BLOB} ${reportGranted} ${RPC_OTHER}`), '/');
	// Later dropped by the PDS on refresh: unrelated upgrades stop asking for it.
	await restore(ctx);
	ctx.t.nextRefreshScope = `atproto ${POST} ${BLOB} ${RPC_OTHER}`;
	await ctx.auth.api.getPermissions({ refresh: true });
	await restore(ctx);
	await ctx.auth.api.requestPermissions({ scope: report.replace('&action=create', '') }).catch((e) => assert.match(e.message, /not declared/));
	ctx.config.scope.push('repo:app.example.other');
	ctx.auth = createAtprotoAuth(ctx.config);
	await ctx.auth.api.requestPermissions({ scope: 'repo:app.example.other' });
	assert.equal(lastScope(ctx), `atproto ${POST} ${BLOB} ${RPC_OTHER} repo:app.example.other`);
	assert.equal(await callback(ctx, `atproto ${POST} ${BLOB} ${RPC_OTHER} repo:app.example.other`), '/');
	await ctx.auth.api.startLogin({ handle: 'test.example.com' });
	assert.equal(lastScope(ctx), `atproto ${POST} ${BLOB} ${RPC_OTHER} repo:app.example.other`);
});

test('exact matching never accepts a broader, narrower or partial Space grant', async () => {
	const ctx = await setup(['atproto', POST, report]);
	enableScopes(ctx);
	await login(ctx, 'atproto');
	const partial = report.replace('&collection=tools.atmo.moderation.appeal', '');
	for (const grant of [partial, `${report}&collection=tools.atmo.moderation.other`,
		report.replace('&action=create', ''), report.replace(group, formerGroup), report.replace('space:', 'space?type=')]) {
		await ctx.auth.api.requestPermissions({ scope: report });
		assert.equal(await callback(ctx, `atproto ${grant}`), '/?error=permissions_missing', grant);
		await restore(ctx);
		assert.deepEqual(history(ctx), ['atproto']);
		ctx.t.nextRefreshScope = 'atproto';
		await ctx.auth.api.getPermissions({ refresh: true });
	}
	await ctx.auth.api.requestPermissions({ scope: POST });
	assert.equal(lastScope(ctx), `atproto ${POST}`);
});

test('stale exact replay and lost grants are rejected at the callback', async () => {
	const ctx = await setup(['atproto', POST, BLOB, report]);
	enableScopes(ctx);
	await login(ctx, `atproto ${report}`);
	await ctx.auth.api.requestPermissions({ scope: POST });
	assert.equal(lastScope(ctx), `atproto ${report} ${POST}`);
	const stale = [...ctx.states.data.keys()].at(-1);
	// The grant lost the report after this flow began: its implicit replay is stale.
	ctx.t.nextRefreshScope = 'atproto';
	await ctx.auth.api.getPermissions({ refresh: true });
	assert.equal(await callback(ctx, `atproto ${report} ${POST}`, { stateId: stale }), '/?error=auth_failed');
	assert.equal(ctx.sessions.data.get(DID).tokenSet.scope, 'atproto');
	// Parallel: an explicit report request completes before an older unrelated one.
	await restore(ctx);
	await ctx.auth.api.requestPermissions({ scope: POST });
	const early = [...ctx.states.data.keys()].at(-1);
	await ctx.auth.api.requestPermissions({ scope: report });
	assert.equal(await callback(ctx, `atproto ${reportGranted}`), '/');
	assert.equal(await callback(ctx, `atproto ${POST}`, { stateId: early }), '/?error=auth_failed');
	assert.equal(ctx.sessions.data.get(DID).tokenSet.scope, `atproto ${reportGranted}`);
});

test('rotation retires only the former exact grant; legacy RPC selectors combine', async () => {
	const ctx = await setup(['atproto', POST, formerReport, formerRpc]);
	await login(ctx, `atproto ${formerReport} ${formerRpc}`, `atproto ${formerReport} ${formerRpc} ${RPC_OTHER}`);
	enableScopes(ctx, ['atproto', POST, BLOB, report], { replayGrantedRpc: [formerRpc] });
	// Retired tokens are not requested; an unrelated grant outside the history stays protected.
	await ctx.auth.api.requestPermissions({ scope: POST });
	assert.equal(lastScope(ctx), `atproto ${POST}`);
	assert.equal(await callback(ctx, `atproto ${POST}`), '/?error=auth_failed');
	await ctx.auth.api.requestPermissions({ scope: POST });
	assert.equal(await callback(ctx, `atproto ${POST} ${RPC_OTHER}`), '/');
	await restore(ctx);
	assert.deepEqual(history(ctx), ['atproto', POST]);
	await assert.rejects(ctx.auth.api.requestPermissions({ scope: formerReport }), /not declared/);
	// The current report is still only explicit.
	await ctx.auth.api.requestPermissions({ scope: BLOB });
	assert.equal(lastScope(ctx), `atproto ${POST} ${BLOB}`);
});

test('a former exact grant without matching history is never retired', async () => {
	const ctx = await setup(['atproto', POST, formerReport]);
	await login(ctx, 'atproto', `atproto ${formerReport}`);
	enableScopes(ctx, ['atproto', POST, report]);
	await ctx.auth.api.requestPermissions({ scope: POST });
	assert.equal(await callback(ctx, `atproto ${POST}`), '/?error=auth_failed');
});

test('retiring an exact selection keeps a grant still covered by another declaration', async () => {
	const create = `${POST}?action=create`;
	for (const startedBefore of [true, false]) {
		const ctx = await setup(['atproto', POST, create, BLOB]);
		await login(ctx, `atproto ${POST} ${create}`, `atproto ${create}`);
		const retire = () => enableScopes(ctx, ['atproto', POST, BLOB], { replayGrantedScopes: [create] });
		// Snapshot conservation (flow starts after retirement) and latest-grant conservation.
		if (!startedBefore) retire();
		await ctx.auth.api.requestPermissions({ scope: BLOB });
		const flow = [...ctx.states.data.keys()].at(-1);
		if (startedBefore) retire();
		assert.equal(await callback(ctx, `atproto ${BLOB}`, { stateId: flow }), '/?error=auth_failed');
		assert.equal(ctx.sessions.data.get(DID).tokenSet.scope, `atproto ${create}`);
		await ctx.auth.api.requestPermissions({ scope: BLOB });
		assert.equal(await callback(ctx, `atproto ${create} ${BLOB}`), '/');
	}
});

test('an exact selection is checked on its own in mixed requests and with requirements', async () => {
	const ctx = await setup(['atproto', POST, INCLUDE, report]);
	enableScopes(ctx);
	await login(ctx);
	const repoCreate = { type: 'repo', collection: 'app.example.post', action: 'create' };
	for (const requirements of [undefined, [repoCreate]]) {
		await ctx.auth.api.requestPermissions({ scope: [INCLUDE, report], requirements });
		assert.equal(await callback(ctx, `atproto ${POST}`), '/?error=permissions_missing');
		await restore(ctx);
	}
	// A held requirement does not skip authorization for a missing exact selection.
	const flow = await ctx.auth.api.requestPermissions({ scope: [POST, report], requirements: [repoCreate] });
	assert.ok(flow.url);
	assert.equal(await callback(ctx, `atproto ${POST} ${reportGranted}`), '/');
	await restore(ctx);
	assert.deepEqual(
		await ctx.auth.api.requestPermissions({ scope: [POST, report], requirements: [repoCreate] }),
		{ url: null }
	);
});

test('a partial Space grant stays protected; recovery is a fresh explicit authorization', async () => {
	const ctx = await setup(['atproto', POST, report]);
	enableScopes(ctx);
	await login(ctx, `atproto ${POST}`);
	const partial = report.replace('&collection=tools.atmo.moderation.appeal', '');
	await ctx.auth.api.requestPermissions({ scope: report });
	assert.equal(await callback(ctx, `atproto ${POST} ${partial}`), '/?error=permissions_missing');
	await restore(ctx);
	assert.deepEqual(history(ctx), ['atproto', POST]);
	// No refresh in between: the partial token is not replayed but cannot be dropped silently.
	await ctx.auth.api.requestPermissions({ scope: report });
	assert.equal(lastScope(ctx), `atproto ${POST} ${report}`);
	assert.equal(await callback(ctx, `atproto ${POST} ${report}`), '/?error=auth_failed');
	assert.equal(ctx.sessions.data.get(DID).tokenSet.scope, `atproto ${POST} ${partial}`);
	await ctx.auth.api.startLogin({ handle: 'test.example.com', scope: ['atproto', POST, report] });
	assert.equal(await callback(ctx, `atproto ${POST} ${report}`), '/');
	await restore(ctx);
	assert.deepEqual(history(ctx), ['atproto', POST, report]);
});

test('partial grant reports missing new permissions without claiming a successful upgrade', async () => {
	const ctx = await setup();
	await login(ctx);
	await ctx.auth.api.requestPermissions({ scope: POST, returnTo: '/compose' });
	assert.equal(await callback(ctx, 'atproto'), '/compose?error=permissions_missing');
	await restore(ctx);
	assert.equal((await ctx.auth.api.getPermissions()).did, DID);
	assert.equal(
		await ctx.auth.api.can({ type: 'repo', collection: 'app.example.post', action: 'create' }),
		false
	);
});
for (const returnTo of ['/a/..//evil.example', '/%2e%2e//evil.example', '/a/%2E%2e//evil.example']) {
	for (const outcome of ['auth_denied', 'auth_failed', 'permissions_missing']) {
		test(`callback ${outcome} cannot turn ${returnTo} into an external redirect`, async () => {
			const ctx = await setup();
			if (outcome === 'permissions_missing') {
				await login(ctx);
				await ctx.auth.api.requestPermissions({ scope: POST, returnTo });
			} else {
				await ctx.auth.api.startLogin({ handle: 'test.example.com', scope: 'atproto', returnTo });
			}
			if (outcome === 'auth_failed') ctx.t.tokenError = true;
			const location = await callback(ctx, 'atproto', {
				error: outcome === 'auth_denied' ? 'access_denied' : undefined
			});
			assert.equal(location, `/?error=${outcome}${outcome === 'auth_denied' ? '&error_code=access_denied' : ''}`);
			assert.equal(new URL(location, 'https://client.example.com').origin, 'https://client.example.com');
		});
	}
}
test('callback error redirects preserve local encoded paths, queries, and fragments', async () => {
	const ctx = await setup();
	await ctx.auth.api.startLogin({
		handle: 'test.example.com', scope: 'atproto',
		returnTo: '/team/%F0%9F%8C%B1?draft=hello%20world#step%202'
	});
	assert.equal(
		await callback(ctx, '', { error: 'access_denied' }),
		'/team/%F0%9F%8C%B1?draft=hello+world&error=auth_denied&error_code=access_denied#step%202'
	);
});
test('legacy callback error return cookies cannot normalize into external redirects', async () => {
	const ctx = await setup();
	ctx.t.event.cookies.set('oauth_return_to', '/a/..//evil.example');
	assert.equal(await callback(ctx, '', { stateId: 'unknown', error: 'access_denied' }), '/?error=auth_failed');
});
test('callback passes the authorization server error code through, never its description', async () => {
	const ctx = await setup();
	await ctx.auth.api.startLogin({ handle: 'test.example.com', scope: 'atproto', returnTo: '/login?x=1' });
	const stateId = [...ctx.states.data.keys()].at(-1);
	ctx.t.event.url = new URL(
		`https://client.example.com/oauth/callback?state=${stateId}&iss=https://as.example.com&error=invalid_scope&error_description=TEST-ONLY%20detail`
	);
	const location = await ctx.auth.handlers.callback(ctx.t.event).catch((e) => e.location);
	assert.equal(location, '/login?x=1&error=auth_failed&error_code=invalid_scope');
	await ctx.auth.api.startLogin({ handle: 'test.example.com', scope: 'atproto' });
	assert.equal(
		await callback(ctx, '', { error: 'access_denied' }),
		'/?error=auth_denied&error_code=access_denied'
	);
	// Only codes from the OAuth specifications pass: free text, markup, and well-formed text of
	// the authorization server's own choosing are dropped.
	for (const bad of ['Invalid Scope', '<script>', 'a'.repeat(65), 'account_locked_visit_evil_example', 'constructor']) {
		await ctx.auth.api.startLogin({ handle: 'test.example.com', scope: 'atproto' });
		assert.equal(await callback(ctx, '', { error: bad }), '/?error=auth_failed');
	}
	// A failure on our side (no error from the authorization server) has no code.
	await ctx.auth.api.startLogin({ handle: 'test.example.com', scope: 'atproto' });
	ctx.t.tokenError = true;
	assert.equal(await callback(ctx, 'atproto'), '/?error=auth_failed');
});
test('a retry from an error page does not carry the earlier attempt’s error code along', async () => {
	const ctx = await setup();
	// The login helper returns to the current URL, which still shows the first failure.
	const returnTo = '/login?x=1&error=auth_failed&error_code=invalid_scope';
	await ctx.auth.api.startLogin({ handle: 'test.example.com', scope: 'atproto', returnTo });
	ctx.t.tokenError = true;
	assert.equal(await callback(ctx, 'atproto'), '/login?x=1&error=auth_failed');
	ctx.t.tokenError = false;
	await ctx.auth.api.startLogin({ handle: 'test.example.com', scope: 'atproto', returnTo });
	assert.equal(
		await callback(ctx, '', { error: 'access_denied' }),
		'/login?x=1&error=auth_denied&error_code=access_denied'
	);
	// An upgrade that comes back without the permission asked for has an outcome but no code.
	await login(ctx);
	await ctx.auth.api.requestPermissions({ scope: POST, returnTo });
	assert.equal(await callback(ctx, 'atproto'), '/login?x=1&error=permissions_missing');
});
test('a rejected authorization request reports the error code to startLogin and the login endpoint', async () => {
	const ctx = await setup();
	ctx.t.parError = 'invalid_scope';
	await assert.rejects(
		ctx.auth.api.startLogin({ handle: 'test.example.com', scope: 'atproto' }),
		(e) => {
			assert.equal(e.status, 400);
			// SvelteKit 3 adds the status to the body, so compare the fields, not the whole object.
			assert.equal(e.body.message, 'Unable to start authorization');
			assert.equal(e.body.code, 'invalid_scope');
			return true;
		}
	);
	ctx.t.parError = 'account_locked_visit_evil_example';
	await assert.rejects(
		ctx.auth.api.startLogin({ handle: 'test.example.com', scope: 'atproto' }),
		(e) => e.status === 400 && !('code' in e.body)
	);
	ctx.t.parError = undefined;
	ctx.t.fetch = async () => { throw new Error('SCRIPTED NETWORK OUTAGE'); };
	await assert.rejects(
		ctx.auth.api.startLogin({ handle: 'test.example.com', scope: 'atproto' }),
		(e) => {
			assert.equal(e.body.message, 'Unable to start authorization');
			assert.equal('code' in e.body, false);
			return true;
		}
	);
});
test('missing concrete permission-set requirements are reported even if the include was requested', async () => {
	const ctx = await setup();
	await login(ctx);
	await ctx.auth.api.requestPermissions({
		scope: INCLUDE,
		requirements: [{ type: 'repo', collection: 'app.example.newRecord', action: 'create' }]
	});
	assert.equal(await callback(ctx, `atproto ${POST}`), '/?error=permissions_missing');
});
test('already granted concrete features skip even when legacy include history is unknown', async () => {
	const ctx = await setup(['atproto', INCLUDE, BLOB]);
	await login(ctx, `atproto ${INCLUDE}`, `atproto ${POST}`);
	delete ctx.sessions.data.get(DID).svelteAtproto;
	assert.deepEqual(
		await ctx.auth.api.requestPermissions({
			scope: INCLUDE,
			requirements: [{ type: 'repo', collection: 'app.example.post', action: 'create' }]
		}),
		{ url: null }
	);
	await assert.rejects(
		ctx.auth.api.requestPermissions({ scope: BLOB }),
		/Previous requested scopes are unknown/
	);
});
test('declining an upgrade consumes state and preserves the existing session', async () => {
	const ctx = await setup();
	await login(ctx);
	const before = ctx.sessions.data.get(DID);
	await ctx.auth.api.requestPermissions({ scope: POST, returnTo: '/compose?draft=1' });
	assert.equal(
		await callback(ctx, '', { error: 'access_denied' }),
		'/compose?draft=1&error=auth_denied&error_code=access_denied'
	);
	assert.equal(ctx.sessions.data.get(DID), before);
	assert.equal((await restore(ctx)).did, DID);
	assert.equal(ctx.states.data.size, 0);
});
test('a reduced upgrade grant is rejected before SDK replacement and the new token is revoked', async () => {
	const ctx = await setup();
	await login(ctx, `atproto ${POST}`);
	const before = ctx.sessions.data.get(DID);
	await ctx.auth.api.requestPermissions({ scope: BLOB });
	assert.equal(await callback(ctx, `atproto ${BLOB}`), '/?error=auth_failed');
	assert.equal(ctx.sessions.data.get(DID), before);
	assert.ok(ctx.t.requests.some((r) => r.path === '/revoke'));
});
test('upgrade conservation uses its grant snapshot even if a refresh removed the old record', async () => {
	const ctx = await setup();
	await login(ctx, `atproto ${POST}`);
	await ctx.auth.api.requestPermissions({ scope: BLOB });
	ctx.sessions.data.delete(DID);
	assert.equal(await callback(ctx, `atproto ${BLOB}`), '/?error=auth_failed');
	assert.equal(ctx.sessions.data.has(DID), false);
});
test('identity mismatch is rejected by the real SDK and never replaces the original account', async () => {
	const ctx = await setup();
	await login(ctx);
	await ctx.auth.api.requestPermissions({ scope: POST });
	assert.equal(await callback(ctx, `atproto ${POST}`, { did: OTHER_DID }), '/?error=auth_failed');
	assert.equal((await readSessionCookie(ctx.t.event.cookies, resolveConfig(ctx.config))).did, DID);
	assert.equal(ctx.sessions.data.has(OTHER_DID), false);
});
test('scope changes retain old login; signed legacy scope cookie migrates the original request', async () => {
	const ctx = await setup();
	await login(ctx, `atproto ${INCLUDE}`, `atproto ${POST}`);
	delete ctx.sessions.data.get(DID).svelteAtproto;
	await setSignedCookie(ctx.t.event.cookies, 'scope', `atproto ${INCLUDE}`, secret, { path: '/' });
	const changed = resolveConfig({
		...ctx.config,
		scope: ['atproto', INCLUDE, BLOB, 'repo:app.example.newRecord']
	});
	assert.equal((await restoreSession(ctx.t.event, changed)).did, DID);
	assert.deepEqual(ctx.sessions.data.get(DID).svelteAtproto.requestedScope, ['atproto', INCLUDE]);
	assert.equal(ctx.t.event.cookies.get('scope'), undefined);
});
test('unknown history does not assume today’s configured scopes were requested', async () => {
	const ctx = await setup();
	await login(ctx, `atproto ${INCLUDE}`, `atproto ${POST}`);
	delete ctx.sessions.data.get(DID).svelteAtproto;
	assert.equal((await ctx.auth.api.getPermissions()).requestedScope, null);
	// POST is explicitly declared here, so exact direct grant reconstruction is possible.
	await ctx.auth.api.requestPermissions({ scope: BLOB });
	assert.deepEqual([...ctx.states.data.values()].at(-1).userState.requestedScope, [
		'atproto',
		POST,
		BLOB
	]);
});
test('simultaneous flows have separate return paths and stale upgrades cannot remove newer requests', async () => {
	const ctx = await setup();
	await login(ctx);
	await ctx.auth.api.requestPermissions({ scope: POST, returnTo: '/first' });
	const first = [...ctx.states.data.keys()].at(-1);
	await ctx.auth.api.requestPermissions({ scope: BLOB, returnTo: '/second' });
	const second = [...ctx.states.data.keys()].at(-1);
	assert.equal(await callback(ctx, `atproto ${POST}`, { stateId: first }), '/first');
	assert.equal(
		await callback(ctx, `atproto ${POST} ${BLOB}`, { stateId: second }),
		'/second?error=auth_failed'
	);
	assert.deepEqual(ctx.sessions.data.get(DID).svelteAtproto.requestedScope, ['atproto', POST]);
});
test('state replay and forged state are rejected without deleting a valid session', async () => {
	const ctx = await setup();
	await login(ctx);
	await ctx.auth.api.requestPermissions({ scope: POST });
	const stateId = [...ctx.states.data.keys()].at(-1);
	assert.equal(await callback(ctx, `atproto ${POST}`, { stateId }), '/');
	assert.equal(await callback(ctx, `atproto ${POST}`, { stateId }), '/?error=auth_failed');
	assert.equal(await callback(ctx, 'atproto', { stateId: 'forged' }), '/?error=auth_failed');
	assert.equal((await restore(ctx)).did, DID);
});
test('transient refresh outage retains cookie and stored session for retry', async () => {
	const ctx = await setup();
	await login(ctx);
	ctx.sessions.data.get(DID).tokenSet.expires_at = 0;
	ctx.t.tokenError = true;
	assert.equal((await restore(ctx)).did, null);
	assert.equal((await readSessionCookie(ctx.t.event.cookies, resolveConfig(ctx.config))).did, DID);
	assert.equal(ctx.sessions.data.has(DID), true);
	ctx.t.tokenError = false;
	assert.equal((await restore(ctx)).did, DID);
});
test('SDK swallowing a transient store read does not clear the valid identity cookie', { skip: storeHooksSkipped }, async () => {
	const ctx = await setup();
	await login(ctx);
	const get = ctx.sessions.get;
	let failed = false;
	ctx.sessions.get = async (did) => {
		if (!failed) {
			failed = true;
			throw new Error('SCRIPTED storage outage');
		}
		return get(did);
	};
	assert.equal((await restore(ctx)).did, null);
	assert.equal((await readSessionCookie(ctx.t.event.cookies, resolveConfig(ctx.config))).did, DID);
	assert.equal((await restore(ctx)).did, DID);
});
test('history read failure during refresh keeps the refreshed tokens instead of revoking them', { skip: storeHooksSkipped }, async () => {
	const ctx = await setup();
	await login(ctx);
	ctx.sessions.data.get(DID).tokenSet.expires_at = 0;
	const get = ctx.sessions.get;
	let reads = 0;
	// First read is the SDK's own lookup; the second is the history-preserving decorator.
	ctx.sessions.get = async (did) => {
		if (++reads === 2) throw new Error('SCRIPTED storage outage');
		return get(did);
	};
	assert.equal((await restore(ctx)).did, DID);
	assert.equal(ctx.t.requests.some((r) => r.path === '/revoke'), false);
	const stored = ctx.sessions.data.get(DID);
	assert.ok(stored.tokenSet.expires_at > Date.now());
	assert.deepEqual(stored.svelteAtproto.requestedScope, ['atproto']);
	assert.equal((await restore(ctx)).did, DID, 'refresh must preserve the cookie generation');
});
test('real revocation deletes the stored session and clears auth cookies', async () => {
	const ctx = await setup();
	await login(ctx);
	ctx.sessions.data.get(DID).tokenSet.expires_at = 0;
	ctx.t.invalidGrant = true;
	assert.equal((await restore(ctx)).did, null);
	assert.equal(ctx.sessions.data.has(DID), false);
	assert.equal(ctx.t.event.cookies.get('did'), undefined);
});
test('new state-bound return paths neither inherit nor consume legacy return cookies', async () => {
	const ctx = await setup();
	ctx.t.event.cookies.set('oauth_return_to', '/legacy', { path: '/' });
	await ctx.auth.api.startLogin({ handle: 'test.example.com', scope: 'atproto' });
	assert.equal(await callback(ctx, 'atproto'), '/');
	assert.equal(ctx.t.event.cookies.get('oauth_return_to'), '/legacy');
	await ctx.auth.api.startLogin({ scope: 'atproto' });
	[...ctx.states.data.values()].at(-1).userState = undefined;
	assert.equal(await callback(ctx, 'atproto'), '/?error=auth_failed');
	assert.equal(ctx.t.event.cookies.get('oauth_return_to'), '/legacy');
});
test('POST endpoints restore locals first, accept scope overrides, and reject malformed input', async () => {
	const ctx = await setup();
	await login(ctx);
	ctx.t.event.locals = {};
	ctx.t.event.url = new URL('https://client.example.com/oauth/permissions');
	ctx.t.event.request = new Request(ctx.t.event.url, {
		method: 'POST',
		headers: { 'content-type': 'application/json' },
		body: JSON.stringify({ scope: POST })
	});
	const result = await ctx.auth.handle({
		event: ctx.t.event,
		resolve: () => assert.fail('Unexpected route')
	});
	assert.ok((await result.json()).url);
	ctx.t.event.request = new Request(ctx.t.event.url, {
		method: 'POST',
		headers: { 'content-type': 'application/json' },
		body: 'null'
	});
	assert.equal((await ctx.auth.handlers.permissions(ctx.t.event)).status, 400);
});
test('logout deletes session, request history, and cookies', async () => {
	const ctx = await setup();
	await login(ctx);
	const { refresh_token } = structuredClone(ctx.sessions.data.get(DID).tokenSet);
	await ctx.auth.api.logout();
	assert.equal(ctx.sessions.data.has(DID), false);
	assert.equal(ctx.t.event.cookies.get('did'), undefined);
	// The whole grant is revoked, by its refresh token (@atcute/oauth-node-client >= 2.1).
	assert.deepEqual(
		ctx.t.requests.filter((r) => r.path === '/revoke').map((r) => r.body.get('token')),
		[refresh_token]
	);
});
test('adapter decorator delegates clear and rejects missing identity grants', async () => {
	const store = memoryStore();
	const decorated = authorizationSessions(store, {
		expectedDid: DID,
		requestedScope: ['atproto'],
		upgrade: false
	});
	await assert.rejects(decorated.set(DID, { tokenSet: { scope: POST } }), /missing_identity/);
	await store.set(DID, {});
	await decorated.clear();
	assert.equal(store.data.size, 0);
});
test('legacy in-flight callbacks fail closed without replacing an existing session', async () => {
	const ctx = await setup();
	await login(ctx, `atproto ${POST}`);
	await ctx.auth.api.startLogin({ scope: 'atproto' });
	[...ctx.states.data.values()].at(-1).userState = undefined;
	await setSignedCookie(ctx.t.event.cookies, 'scope', `atproto ${POST}`, secret, { path: '/' });
	const before = ctx.sessions.data.get(DID);
	assert.equal(await callback(ctx, 'atproto'), '/?error=auth_failed');
	assert.equal(ctx.sessions.data.get(DID), before);
});
test('concurrent callback commits serialize rather than losing a newer request union', async () => {
	const ctx = await setup();
	await login(ctx);
	await ctx.auth.api.requestPermissions({ scope: POST, returnTo: '/first' });
	const first = [...ctx.states.data.keys()].at(-1);
	await ctx.auth.api.requestPermissions({ scope: BLOB, returnTo: '/second' });
	const second = [...ctx.states.data.keys()].at(-1);
	const set = ctx.sessions.set;
	ctx.sessions.set = async (...args) => {
		await new Promise((r) => setTimeout(r, 5));
		return set(...args);
	};
	const run = async (state, grant) => {
		const callbackEvent = event(
			`/oauth/callback?state=${state}&code=${state}&iss=https://as.example.com`
		);
		callbackEvent.cookies = ctx.t.event.cookies;
		ctx.t.tokens.set(state, { scope: grant });
		try {
			await ctx.auth.handlers.callback(callbackEvent);
		} catch (e) {
			assert.equal(e.status, 303);
			return e.location;
		}
	};
	const results = await Promise.all([
		run(first, `atproto ${POST}`),
		run(second, `atproto ${BLOB}`)
	]);
	assert.equal(results.filter((s) => s.includes('auth_failed')).length, 1);
	assert.equal(results.filter((s) => !s.includes('auth_failed')).length, 1);
});
test('refresh in flight cannot overwrite a subsequently completed upgrade', async () => {
	const ctx = await setup();
	await login(ctx);
	await ctx.auth.api.requestPermissions({ scope: POST });
	const state = [...ctx.states.data.keys()].at(-1);
	const entered = Promise.withResolvers(),
		released = Promise.withResolvers();
	const transport = ctx.t.fetch;
	ctx.t.fetch = async (url, options) => {
		const request = url instanceof Request ? url : new Request(url, options);
		if (
			new URL(request.url).pathname === '/token' &&
			new URLSearchParams(await request.clone().text()).get('grant_type') === 'refresh_token'
		) {
			entered.resolve();
			await released.promise;
		}
		return transport(url, options);
	};
	const refresh = ctx.auth.api.getPermissions({ refresh: true });
	await entered.promise;
	const upgrade = callback(ctx, `atproto ${POST}`, { stateId: state });
	await new Promise((r) => setTimeout(r, 5));
	released.resolve();
	await refresh;
	assert.equal(await upgrade, '/');
	assert.equal(ctx.sessions.data.get(DID).tokenSet.scope, `atproto ${POST}`);
});
test('upgrade after signout fails and consumes its pending state', async () => {
	const ctx = await setup();
	await login(ctx);
	await ctx.auth.api.requestPermissions({ scope: POST });
	const stateId = [...ctx.states.data.keys()].at(-1);
	await ctx.auth.api.logout();
	assert.equal(await callback(ctx, `atproto ${POST}`, { stateId }), '/?error=auth_failed');
	assert.equal(ctx.states.data.size, 0);
	assert.equal(ctx.sessions.data.has(DID), false);
});
test('an upgrade awaiting token exchange cannot recreate a session after logout', async () => {
	const ctx = await setup();
	await login(ctx);
	await ctx.auth.api.requestPermissions({ scope: POST });
	const state = [...ctx.states.data.keys()].at(-1);
	ctx.t.tokens.set(state, { scope: `atproto ${POST}` });
	const callbackEvent = event(
		`/oauth/callback?state=${state}&code=${state}&iss=https://as.example.com`
	);
	// Separate requests retain their own incoming cookie jars even after logout.
	for (const { name, value } of ctx.t.event.cookies.getAll())
		callbackEvent.cookies.set(name, value);
	const cookieWrites = [];
	const setCookie = callbackEvent.cookies.set;
	callbackEvent.cookies.set = (...args) => {
		cookieWrites.push(args[0]);
		return setCookie(...args);
	};
	const entered = Promise.withResolvers(), released = Promise.withResolvers();
	const transport = ctx.t.fetch;
	ctx.t.fetch = async (url, options) => {
		const request = url instanceof Request ? url : new Request(url, options);
		if (new URL(request.url).pathname === '/token' &&
			new URLSearchParams(await request.clone().text()).get('code') === state) {
			entered.resolve();
			await released.promise;
		}
		return transport(url, options);
	};
	const upgrade = ctx.auth.handlers.callback(callbackEvent).catch((e) => {
		assert.equal(e.status, 303);
		return e.location;
	});
	await entered.promise;
	try {
		await ctx.auth.api.logout();
		assert.equal(ctx.sessions.data.has(DID), false);
	} finally {
		released.resolve();
	}
	assert.equal(await upgrade, '/?error=auth_failed');
	assert.equal(ctx.sessions.data.has(DID), false);
	assert.equal(ctx.states.data.size, 0);
	assert.equal(ctx.t.event.cookies.get('did'), undefined);
	assert.deepEqual(cookieWrites, [], 'rejected callback must not issue a fresh login cookie');
	assert.ok(ctx.t.requests.filter((r) => r.path === '/revoke' &&
		r.body.get('token')?.startsWith('TEST-ONLY-')).length >= 2,
		'both the old login and rejected callback token must be revoked');
});

test('an old upgrade cannot replace a new login for the same DID after logout', async () => {
	const ctx = await setup();
	await login(ctx);
	await ctx.auth.api.requestPermissions({ scope: POST });
	const stateId = [...ctx.states.data.keys()].at(-1);
	await ctx.auth.api.logout();
	await login(ctx);
	const replacement = ctx.sessions.data.get(DID);
	assert.equal(await callback(ctx, `atproto ${POST}`, { stateId }), '/?error=auth_failed');
	assert.equal(ctx.sessions.data.get(DID), replacement);
	assert.equal(ctx.states.data.size, 0);
});

test('logout serializes with an upgrade commit already holding the session lock', { skip: storeHooksSkipped }, async () => {
	const ctx = await setup();
	await login(ctx);
	await ctx.auth.api.requestPermissions({ scope: POST });
	const entered = Promise.withResolvers(), released = Promise.withResolvers();
	const set = ctx.sessions.set;
	ctx.sessions.set = async (did, value) => {
		if (value.tokenSet.scope === `atproto ${POST}`) {
			entered.resolve();
			await released.promise;
		}
		return set(did, value);
	};
	const upgrade = callback(ctx, `atproto ${POST}`);
	await entered.promise;
	const logout = ctx.auth.api.logout();
	try {
		// Let logout reach its session lock while the commit is blocked.
		await new Promise((r) => setTimeout(r, 5));
	} finally {
		released.resolve();
	}
	await Promise.all([upgrade, logout]);
	assert.equal(ctx.sessions.data.has(DID), false);
	assert.equal(ctx.t.event.cookies.get('did'), undefined);
});

test('an upgrade arriving during logout revocation is rejected: the session is deleted first', async () => {
	const ctx = await setup();
	await login(ctx);
	await ctx.auth.api.requestPermissions({ scope: POST });
	const stateId = [...ctx.states.data.keys()].at(-1);
	const entered = Promise.withResolvers(), released = Promise.withResolvers();
	const transport = ctx.t.fetch;
	let paused = false;
	ctx.t.fetch = async (url, options) => {
		const request = url instanceof Request ? url : new Request(url, options);
		if (new URL(request.url).pathname === '/revoke' && !paused) {
			paused = true;
			entered.resolve();
			await released.promise;
		}
		return transport(url, options);
	};
	const logout = ctx.auth.api.logout();
	await entered.promise;
	const upgrade = callback(ctx, `atproto ${POST}`, { stateId });
	try {
		await new Promise((r) => setTimeout(r, 5));
		// Logout deletes under the session lock, then revokes remotely without holding it.
		assert.equal(ctx.sessions.data.has(DID), false);
	} finally {
		released.resolve();
	}
	await logout;
	assert.equal(await upgrade, '/?error=auth_failed');
	assert.equal(ctx.sessions.data.has(DID), false);
});

test('failed remote revocation still deletes the session and invalidates upgrades', async () => {
	const ctx = await setup();
	await login(ctx);
	await ctx.auth.api.requestPermissions({ scope: POST });
	const stateId = [...ctx.states.data.keys()].at(-1);
	const transport = ctx.t.fetch;
	let revokes = 0;
	ctx.t.fetch = async (url, options) => {
		const request = url instanceof Request ? url : new Request(url, options);
		if (new URL(request.url).pathname === '/revoke') {
			revokes++;
			throw new Error('SCRIPTED NETWORK OUTAGE');
		}
		return transport(url, options);
	};
	// The SDK swallows a failed /revoke itself, so logout reports nothing.
	const warn = console.warn, messages = [];
	console.warn = (...args) => messages.push(args.join(' '));
	try {
		await ctx.auth.api.logout();
	} finally {
		console.warn = warn;
	}
	assert.equal(revokes, 1, 'the revocation was attempted and failed');
	assert.deepEqual(messages, []);
	assert.equal(ctx.sessions.data.has(DID), false);
	ctx.t.fetch = transport;
	assert.equal(await callback(ctx, `atproto ${POST}`, { stateId }), '/?error=auth_failed');
});

test('revocation that cannot reach the server is reported, and the session is still deleted', async () => {
	const ctx = await setup();
	await login(ctx);
	// A cold auth instance (another isolate) has no cached server metadata, so the outage stops
	// the revocation before any request: the SDK throws and api.logout reports it.
	const cold = createAtprotoAuth(ctx.config);
	const transport = ctx.t.fetch;
	let lookups = 0;
	ctx.t.fetch = async (url, options) => {
		const request = url instanceof Request ? url : new Request(url, options);
		if (new URL(request.url).pathname === '/.well-known/oauth-authorization-server') {
			lookups++;
			throw new Error('SCRIPTED NETWORK OUTAGE');
		}
		return transport(url, options);
	};
	const warn = console.warn, messages = [];
	console.warn = (...args) => messages.push(args.join(' '));
	try {
		assert.deepEqual(await cold.api.logout(), { ok: true });
	} finally {
		console.warn = warn;
		ctx.t.fetch = transport;
	}
	assert.ok(lookups > 0);
	assert.deepEqual(messages, ['atproto-oauth: session revocation failed']);
	assert.equal(ctx.t.requests.some((r) => r.path === '/revoke'), false);
	assert.equal(ctx.sessions.data.has(DID), false);
});

test('login generation survives upgrades and refreshes; missing generations require re-login', async () => {
	const ctx = await setup();
	await login(ctx);
	const id = ctx.sessions.data.get(DID).svelteAtprotoSessionId;
	assert.equal(typeof id, 'string');
	await ctx.auth.api.requestPermissions({ scope: POST });
	assert.equal([...ctx.states.data.values()].at(-1).userState.sessionId, id);
	assert.equal(await callback(ctx, `atproto ${POST}`), '/');
	ctx.t.nextRefreshScope = `atproto ${POST}`;
	// The session object restored before the upgrade belongs to the grant it replaced.
	await assert.rejects(ctx.auth.api.getPermissions({ refresh: true }));
	assert.equal(ctx.sessions.data.has(DID), true);
	// The next request restores the upgraded grant under the same login generation.
	await restore(ctx);
	await ctx.auth.api.getPermissions({ refresh: true });
	assert.equal(ctx.sessions.data.get(DID).svelteAtprotoSessionId, id);
	delete ctx.sessions.data.get(DID).svelteAtprotoSessionId;
	delete ctx.sessions.data.get(DID).svelteAtproto;
	await assert.rejects(ctx.auth.api.requestPermissions({ scope: BLOB }), (error) => error.status === 401);
	assert.equal((await restore(ctx)).did, null);
	assert.equal(ctx.t.event.cookies.get('did'), undefined);
});

test('concurrent callbacks for the same state exchange the code only once', async () => {
	const ctx = await setup();
	await login(ctx);
	await ctx.auth.api.requestPermissions({ scope: POST });
	const state = [...ctx.states.data.keys()].at(-1);
	ctx.t.tokens.set(state, { scope: `atproto ${POST}` });
	const run = async () => {
		const callbackEvent = event(
			`/oauth/callback?state=${state}&code=${state}&iss=https://as.example.com`
		);
		callbackEvent.cookies = ctx.t.event.cookies;
		try {
			await ctx.auth.handlers.callback(callbackEvent);
		} catch (e) {
			assert.equal(e.status, 303);
			return e.location;
		}
	};
	const results = await Promise.all([run(), run()]);
	assert.deepEqual(results.sort(), ['/', '/?error=auth_failed']);
	assert.equal(
		ctx.t.requests.filter((r) => r.path === '/token' && r.body.get('code') === state).length,
		1
	);
});
test('mounted POST endpoints reject cross-origin requests without changing authorization', async () => {
	const ctx = await setup();
	await login(ctx);
	const before = ctx.sessions.data.get(DID);
	ctx.t.event.request = new Request('https://client.example.com/oauth/permissions', {
		method: 'POST',
		headers: { origin: 'https://other.example.com', 'content-type': 'application/json' },
		body: JSON.stringify({ scope: POST })
	});
	assert.equal((await ctx.auth.handlers.permissions(ctx.t.event)).status, 403);
	assert.equal((await ctx.auth.handlers.logout(ctx.t.event)).status, 403);
	assert.equal(ctx.sessions.data.get(DID), before);
});
test('custom production metadata/JWKS paths are used consistently', async () => {
	const ctx = await setup();
	const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
		'sign',
		'verify'
	]);
	const jwk = {
		...(await crypto.subtle.exportKey('jwk', pair.privateKey)),
		kid: 'test',
		alg: 'ES256'
	};
	const oauth = createOAuthClient(
		resolveConfig({
			...ctx.config,
			origin: 'https://client.example.com',
			metadataPath: '/auth/client.json',
			jwksPath: '/auth/keys.json',
			clientAssertionKey: JSON.stringify(jwk)
		})
	);
	assert.equal(oauth.metadata.client_id, 'https://client.example.com/auth/client.json');
	assert.equal(oauth.metadata.jwks_uri, 'https://client.example.com/auth/keys.json');
});
