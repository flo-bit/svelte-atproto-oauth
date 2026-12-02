import type { Cookies } from '@sveltejs/kit';
import type { Did } from '@atcute/lexicons';
import { isDid } from '@atcute/lexicons/syntax';
import { getSignedCookie, setSignedCookie } from './cookie.js';
import { COOKIE_DID, cookieOptions } from './cookies.js';
import type { ResolvedConfig } from './config.js';
import type { Store, StoredSession } from '@atcute/oauth-node-client';
import type { SessionWithHistory } from './authorization.js';

export interface SessionCookie {
	version: 1;
	did: Did;
	sessionId: string;
	expiresAt: number;
}

/** Never upgrade DID-only cookies: that would also upgrade stolen/replayed cookies. */
export async function readSessionCookie(
	cookies: Cookies,
	config: ResolvedConfig
): Promise<SessionCookie | null> {
	const value = await getSignedCookie(cookies, COOKIE_DID, config.cookieSecret);
	if (!value) return null;
	try {
		const parsed = JSON.parse(value) as SessionCookie;
		if (
			parsed?.version !== 1 ||
			!isDid(parsed.did) ||
			typeof parsed.sessionId !== 'string' || !parsed.sessionId ||
			!Number.isSafeInteger(parsed.expiresAt) || parsed.expiresAt <= Date.now()
		) return null;
		return parsed;
	} catch {
		return null;
	}
}

export async function writeSessionCookie(
	cookies: Cookies,
	config: ResolvedConfig,
	did: Did,
	sessionId: string
): Promise<void> {
	const value: SessionCookie = {
		version: 1,
		did,
		sessionId,
		expiresAt: Date.now() + config.cookieMaxAge * 1000
	};
	await setSignedCookie(
		cookies, COOKIE_DID, JSON.stringify(value), config.cookieSecret,
		cookieOptions(config.cookieMaxAge, config.dev)
	);
}

export async function boundSession(
	cookies: Cookies,
	config: ResolvedConfig
): Promise<SessionCookie | null> {
	const identity = await readSessionCookie(cookies, config);
	if (!identity) return null;
	const stored = await config.resolveSessions().get(identity.did) as SessionWithHistory | undefined;
	return stored?.svelteAtprotoSessionId === identity.sessionId ? identity : null;
}

/** Keep the SDK's later reads/refreshes/deletes bound to the restored login too.
 * Callers still need the session lock and strongly consistent storage.
 */
export function boundStore(
	store: Store<Did, StoredSession>,
	identity: SessionCookie
): Store<Did, StoredSession> {
	const current = async (did: Did): Promise<SessionWithHistory | undefined> => {
		if (did !== identity.did || identity.expiresAt <= Date.now()) return undefined;
		const stored = await store.get(did) as SessionWithHistory | undefined;
		return stored?.svelteAtprotoSessionId === identity.sessionId ? stored : undefined;
	};
	return {
		get: current,
		async set(did: Did, session: SessionWithHistory) {
			if (!(await current(did))) throw new Error('Session generation changed');
			await store.set(did, { ...session, svelteAtprotoSessionId: identity.sessionId } as SessionWithHistory);
		},
		async delete(did: Did) {
			if (await current(did)) await store.delete(did);
		},
		async clear() {
			throw new Error('Cannot clear a session-bound store');
		}
	};
}

/** Identifies a grant: every completed authorization (login or upgrade) has its own DPoP key. */
export function grantKey(session: StoredSession | undefined): string | undefined {
	const key = session?.dpopKey as Record<string, unknown> | undefined;
	if (!key) return undefined;
	// The public part when it is a JWK as the SDK stores it; else the whole value.
	return key.x || key.n
		? JSON.stringify([key.kty, key.crv, key.x, key.y, key.n, key.e])
		: JSON.stringify(key);
}

/**
 * Pins a client to the grant it first reads. An `OAuthSession` signs with the DPoP key it was
 * restored with, so it can only ever use that grant. Once the grant is replaced (a new login, a
 * permission upgrade) the object reads nothing, and its writes and deletes do nothing: it must
 * never refresh, overwrite or delete the grant that replaced its own.
 */
export function pinnedStore(store: Store<Did, StoredSession>): Store<Did, StoredSession> {
	const pins = new Map<Did, string>();
	const own = async (did: Did): Promise<StoredSession | undefined> => {
		const stored = await store.get(did);
		const key = grantKey(stored);
		if (!stored || !key) return undefined;
		const pin = pins.get(did);
		if (pin === undefined) pins.set(did, key);
		else if (pin !== key) return undefined;
		return stored;
	};
	return {
		get: own,
		async set(did, session) {
			// Nothing read yet means nothing restored: not this wrapper's case.
			if (!pins.has(did) || (grantKey(session) === pins.get(did) && (await own(did))))
				await store.set(did, session);
		},
		async delete(did) {
			if (!pins.has(did) || (await own(did))) await store.delete(did);
		},
		clear: () => store.clear()
	};
}
