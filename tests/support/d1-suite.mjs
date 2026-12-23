import './register.mjs';
import assert from 'node:assert/strict';
import { nodeRuntime, memoryStore, d1Store, DID, POST } from './runtime.mjs';
import { pdsRules, isolateLock } from './pds-rules.mjs';

/**
 * What tests/d1-sessions.mjs and the tests/d1-lease-*.mjs files share: two auth instances on one
 * D1 database, as two Workers would be, and the steps of a login.
 */
const { createAtprotoAuth, SessionLockError } = await import('../../src/server/index.ts');
const { resolveConfig } = await import('../../src/server/config.ts');
const { restoreSession } = await import('../../src/server/session.ts');
export const secret = 'TEST-ONLY-cookie-secret';
export const settle = (promise) => promise.then((value) => ({ value }), (error) => ({ error }));
export const lockError = (reason) => (e) => e instanceof SessionLockError && e.reason === reason;
/** Runs with console.warn captured. */
export async function quiet(operation) {
	const warn = console.warn, messages = [];
	console.warn = (...args) => messages.push(args.join(' '));
	try {
		return { value: await operation(), messages };
	} finally {
		console.warn = warn;
	}
}
export async function setup({ delay = 0, scope = ['atproto', POST], store = {} } = {}) {
	const t = nodeRuntime();
	const pds = pdsRules(t, { delay });
	const first = await d1Store();
	const second = await d1Store(store, first.db);
	const states = memoryStore();
	const input = (sessions) => ({ cookieSecret: secret, scope, sessions, states, requestLock: isolateLock() });
	const a = createAtprotoAuth(input(first)), b = createAtprotoAuth(input(second));
	return { t, pds, db: first.db, sessions: first, second, states, a, b, config: resolveConfig(input(first)), configB: resolveConfig(input(second)) };
}
export async function finish(ctx, browser, grant, auth = ctx.a) {
	const state = [...ctx.states.data.keys()].at(-1);
	ctx.t.tokens.set(state, { scope: grant, did: ctx.t.did });
	browser.url = new URL(`https://client.example.com/oauth/callback?state=${state}&code=${state}&iss=https://as.example.com`);
	return auth.handlers.callback(browser).catch((e) => e.location);
}
export async function login(ctx, { did = DID, browser = ctx.t.event, grant = 'atproto' } = {}) {
	ctx.t.did = did;
	ctx.t.event = browser;
	await ctx.a.api.startLogin({ handle: 'test.example.com', scope: 'atproto' });
	assert.equal(await finish(ctx, browser, grant), '/');
	return browser;
}
export async function upgrade(ctx, browser) {
	Object.assign(browser.locals, await restoreSession(browser, ctx.config));
	ctx.t.event = browser;
	await ctx.a.api.requestPermissions({ scope: POST });
	return finish(ctx, browser, `atproto ${POST}`);
}
export const expire = (ctx, did = DID) => (ctx.sessions.data.get(did).tokenSet.expires_at = 0);
export const ping = (session) => session.handle('/xrpc/app.example.ping');
export const refreshToken = (ctx) => ctx.sessions.data.get(DID).tokenSet.refresh_token;
