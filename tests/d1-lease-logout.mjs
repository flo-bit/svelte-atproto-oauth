import './support/register.mjs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { DID } from './support/runtime.mjs';
import { settle, quiet, setup, login, ping } from './support/d1-suite.mjs';

// One of the three D1 tests that wait out a real 30 s lease. Each has a file, and so a process,
// of its own, so that the waits run side by side. The rest of the suite is tests/d1-sessions.mjs.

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
