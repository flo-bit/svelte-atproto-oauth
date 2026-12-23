import './support/register.mjs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { d1Store, DID } from './support/runtime.mjs';
import { lockError } from './support/d1-suite.mjs';

const { SESSION_COORDINATOR } = await import('../src/server/session-lock.ts');

// One of the three D1 tests that wait out a real 30 s lease. Each has a file, and so a process,
// of its own, so that the waits run side by side. The rest of the suite is tests/d1-sessions.mjs.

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
