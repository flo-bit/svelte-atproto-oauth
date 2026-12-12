import type { RequestEvent } from '@sveltejs/kit';
import { Client } from '@atcute/client';
import type { Did } from '@atcute/lexicons';
import {
	type OAuthSession,
	TokenInvalidError,
	TokenRefreshError,
	TokenRevokedError,
	AuthMethodUnsatisfiableError
} from '@atcute/oauth-node-client';
import { createOAuthClient } from './oauth.js';
import { getSignedCookie } from './cookie.js';
import { bindingHash } from './flow-cookie.js';
import { clearAuthCookies, COOKIE_DID, COOKIE_SCOPE } from './cookies.js';
import type { ResolvedConfig } from './config.js';
import { migrateRequestedScope, type SessionWithHistory } from './authorization.js';
import { boundStore, readSessionCookie, type SessionCookie } from './session-cookie.js';
import { txStore, withSession } from './session-lock.js';

export interface SessionLocals {
	session: OAuthSession | null;
	client: Client | null;
	did: Did | null;
}

const EMPTY: SessionLocals = { session: null, client: null, did: null };

// Kit can wrap the event for loads. Keep metadata off the shared request locals themselves.
const logins = new WeakMap<App.Locals, {
	config: ResolvedConfig;
	session: OAuthSession;
	identity: SessionCookie;
}>();

export function forgetLogin(locals: App.Locals): void {
	logins.delete(locals);
}

export async function loginContext(locals: App.Locals, config: ResolvedConfig) {
	const login = logins.get(locals);
	if (!login || login.config !== config) return undefined;
	const { did, sessionId, expiresAt } = login.identity;
	// Only derive a cache partition when requested. Never return the login ID itself.
	const input = JSON.stringify(['svelte-atproto/login-context/v1', did, sessionId]);
	const generation = await bindingHash(input);
	const current = locals as SessionLocals;
	if (
		logins.get(locals) !== login || current.session !== login.session ||
		current.did !== did || expiresAt <= Date.now()
	) return undefined;
	return { generation, expiresAt };
}

function errorName(e: unknown): string {
	return e instanceof Error ? e.name : typeof e;
}

export async function restoreSession(
	event: RequestEvent,
	config: ResolvedConfig
): Promise<SessionLocals> {
	forgetLogin(event.locals);
	const identity = await readSessionCookie(event.cookies, config);
	if (!identity) {
		if (event.cookies.get(COOKIE_DID)) clearAuthCookies(event.cookies);
		return EMPTY;
	}
	const { did } = identity;

	try {
		const oauth = createOAuthClient(config, undefined, undefined, { identity, pinned: true });
		const session = await oauth.restore(did);
		const savedScope = await getSignedCookie(event.cookies, COOKIE_SCOPE, config.cookieSecret);
		if (savedScope !== null) {
			// Best effort only: bookkeeping failure must not invalidate an otherwise valid login.
			try {
				await withSession(config, did, (tx) =>
					migrateRequestedScope(boundStore(txStore(did, tx), identity), did, savedScope)
				);
				event.cookies.delete(COOKIE_SCOPE, { path: '/' });
			} catch {
				console.warn('atproto-oauth: legacy scope migration deferred');
			}
		}
		const client = new Client({ handler: session });
		logins.set(event.locals, { config, session, identity });
		return { session, client, did };
	} catch (e) {
		// Only clear cookies for genuinely unrecoverable failures.
		// Transient errors (network, KV blip) preserve the cookie so the
		// next request can retry without forcing a full re-login.
		let gone =
			e instanceof TokenInvalidError ||
			e instanceof TokenRevokedError ||
			e instanceof TokenRefreshError ||
			e instanceof AuthMethodUnsatisfiableError;

		let otherGeneration = false;
		if (gone) {
			// The SDK treats a failed store read as a missing session. Verify deletion
			// before clearing identity cookies; an adapter outage is not revocation.
			// Also keep the cookie when another valid generation is present so an
			// eventually-consistent stale KV read after re-login does not wipe the new cookie.
			try {
				const raw = (await config.resolveSessions().get(did)) as SessionWithHistory | undefined;
				otherGeneration =
					typeof raw?.svelteAtprotoSessionId === 'string' &&
					raw.svelteAtprotoSessionId.length > 0 &&
					raw.svelteAtprotoSessionId !== identity.sessionId;
				gone = !otherGeneration && raw?.svelteAtprotoSessionId !== identity.sessionId;
			} catch {
				gone = false;
			}
		}
		if (gone) clearAuthCookies(event.cookies);
		// Error messages can carry upstream URLs or tokens; the class name alone is safe to log.
		else if (!otherGeneration) {
			console.warn(`atproto-oauth: session restoration temporarily failed (${errorName(e)})`);
		}

		return EMPTY;
	}
}
