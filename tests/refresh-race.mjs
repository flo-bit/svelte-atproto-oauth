import './support/register.mjs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { nodeRuntime, memoryStore, durableStore, DID } from './support/runtime.mjs';
import { pdsRules, isolateLock, eventualKV } from './support/pds-rules.mjs';

const { createAtprotoAuth } = await import('../src/server/index.ts');
const { durableSessions } = await import('../src/server/stores/durable.ts');
const secret = 'TEST-ONLY-cookie-secret';

/** Two instances of the library as two isolates would run it: own lock, own SDK clients. */
async function twoInstances(sessionsA, sessionsB, options) {
	const t = nodeRuntime();
	const pds = pdsRules(t, options);
	const states = memoryStore();
	const instance = (sessions) =>
		createAtprotoAuth({ cookieSecret: secret, sessions, states, requestLock: isolateLock() });
	const a = instance(sessionsA), b = instance(sessionsB);
	await a.api.startLogin({ handle: 'test.example.com' });
	const state = [...states.data.keys()].at(-1);
	t.tokens.set(state, { scope: 'atproto', did: DID });
	t.event.url = new URL(`https://client.example.com/oauth/callback?state=${state}&code=${state}&iss=https://as.example.com`);
	await a.handlers.callback(t.event).catch((e) => assert.equal(e.location, '/'));
	return { t, pds, a, b };
}
const usable = async (restored) => !!restored && !!(await restored.session.getTokenInfo()).scope;
const settle = (promise) => promise.then((value) => ({ value }), (error) => ({ error }));

test('KV, two isolates, same moment: both refresh with the same token and the grant is lost', async () => {
	const kv = memoryStore();
	const { pds, a, b } = await twoInstances(kv, kv, { delay: 20 });
	kv.data.get(DID).tokenSet.expires_at = 0;
	await Promise.all([settle(a.api.restoreSession(DID)), settle(b.api.restoreSession(DID))]);
	assert.equal(pds.stats.tokenRequests.length, 2, 'the per-process lock does not see the other isolate');
	assert.equal(pds.stats.tokenRequests[0], pds.stats.tokenRequests[1]);
	assert.equal(pds.stats.replays, 1);
	assert.equal(pds.alive(), false, 'the PDS deleted the grant, including the winner’s new tokens');
	assert.equal(kv.data.has(DID), false, 'the loser deleted the stored session');
	assert.equal(await a.api.restoreSession(DID), null);
});

test('KV, two locations, a minute apart: a stale read replays the token and the grant is lost', async () => {
	const kv = eventualKV();
	const [east, west] = kv.locations;
	const { pds, a, b } = await twoInstances(east, west);
	kv.converge();
	for (const view of kv.locations) view.data.get(DID).tokenSet.expires_at = 0;
	// The host browses in one location: a normal, successful refresh.
	assert.equal(await usable(await a.api.restoreSession(DID)), true);
	assert.equal(pds.alive(), true);
	// A guest redeems an invite elsewhere before KV converged. No two requests overlap.
	await settle(b.api.restoreSession(DID));
	assert.equal(pds.stats.replays, 1);
	assert.equal(pds.alive(), false);
	kv.converge();
	assert.equal(await a.api.restoreSession(DID), null, 'the host is signed out too');
});

test('Durable Object store, two isolates, same moment: one refresh, both get the new token', async () => {
	const first = await durableStore();
	const second = durableSessions(() => first.namespace);
	const { pds, a, b } = await twoInstances(first, second, { delay: 20 });
	first.data.get(DID).tokenSet.expires_at = 0;
	const results = await Promise.all([
		...Array.from({ length: 4 }, () => a.api.restoreSession(DID)),
		...Array.from({ length: 4 }, () => b.api.restoreSession(DID))
	]);
	assert.equal(pds.stats.tokenRequests.length, 1);
	assert.equal(pds.stats.replays, 0);
	assert.equal(pds.alive(), true);
	for (const restored of results) assert.equal(await usable(restored), true);
	assert.equal(first.data.get(DID).tokenSet.refresh_token, pds.current().refresh);
});

test('Durable Object store, one after the other: the second instance reads the refreshed token', async () => {
	const first = await durableStore();
	const second = durableSessions(() => first.namespace);
	const { pds, a, b } = await twoInstances(first, second);
	first.data.get(DID).tokenSet.expires_at = 0;
	assert.equal(await usable(await a.api.restoreSession(DID)), true);
	assert.equal(await usable(await b.api.restoreSession(DID)), true);
	assert.equal(pds.stats.tokenRequests.length, 1);
	// Forced refreshes from both sides rotate one after the other, never with the same token.
	await Promise.all([
		a.api.restoreSession(DID, { refresh: true }),
		b.api.restoreSession(DID, { refresh: true })
	]);
	assert.equal(pds.stats.replays, 0);
	assert.equal(new Set(pds.stats.tokenRequests).size, pds.stats.tokenRequests.length);
	assert.equal(pds.alive(), true);
});
