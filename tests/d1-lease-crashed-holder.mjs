import './support/register.mjs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { DID } from './support/runtime.mjs';
import { lockError, setup, login, expire, refreshToken } from './support/d1-suite.mjs';

const { restoreSession } = await import('../src/server/session.ts');
const { SESSION_COORDINATOR } = await import('../src/server/session-lock.ts');

// One of the three D1 tests that wait out a real 30 s lease. Each has a file, and so a process,
// of its own, so that the waits run side by side. The rest of the suite is tests/d1-sessions.mjs.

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
