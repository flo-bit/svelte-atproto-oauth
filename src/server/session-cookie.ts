import type { Cookies } from '@sveltejs/kit';
import type { Did } from '@atcute/lexicons';
import { isDid } from '@atcute/lexicons/syntax';
import { getSignedCookie, setSignedCookie } from './cookie.js';
import { COOKIE_DID, cookieOptions } from './cookies.js';
import type { ResolvedConfig } from './config.js';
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
 * Callers still need the shared session lock and strongly consistent storage.
 */
export function sessionBoundConfig(config: ResolvedConfig, identity: SessionCookie): ResolvedConfig {
	return {
		...config,
		resolveSessions: () => {
			const store = config.resolveSessions();
			const current = async (did: Did): Promise<SessionWithHistory | undefined> => {
				if (did !== identity.did || identity.expiresAt <= Date.now()) return undefined;
				const stored = await store.get(did) as SessionWithHistory | undefined;
				return stored?.svelteAtprotoSessionId === identity.sessionId ? stored : undefined;
			};
			return {
				get: current,
				async set(did: Did, session: SessionWithHistory) {
					if (!(await current(did))) throw new Error('Session generation changed');
					await store.set(did, { ...session, svelteAtprotoSessionId: identity.sessionId });
				},
				async delete(did: Did) {
					if (await current(did)) await store.delete(did);
				},
				async clear() {
					throw new Error('Cannot clear a session-bound store');
				}
			};
		}
	};
}
