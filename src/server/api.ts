import { error, isHttpError } from '@sveltejs/kit';
import { getRequestEvent } from '$app/server';
import type { ActorIdentifier, Did } from '@atcute/lexicons';
import { Client } from '@atcute/client';
import { isDid } from '@atcute/lexicons/syntax';
import {
	AuthMethodUnsatisfiableError,
	OAuthResponseError,
	TokenInvalidError,
	TokenRefreshError,
	TokenRevokedError,
	type OAuthSession
} from '@atcute/oauth-node-client';
import { grantInfo, type GrantInfo } from './grant.js';
import { createOAuthClient } from './oauth.js';
import { clearAuthCookies } from './cookies.js';
import { boundSession, readSessionCookie } from './session-cookie.js';
import { forgetLogin, loginContext } from './session.js';
import { withSession } from './session-lock.js';
import { bindingHash, createBrowserBinding, setFlowCookie } from './flow-cookie.js';
import {
	requestedScope,
	type AuthorizationState,
	type SessionWithHistory
} from './authorization.js';
import {
	hasCapability,
	hasScopes,
	normalizeScope,
	safeReturnTo,
	upgradeScope,
	validateScope,
	type Capability,
	type PermissionSnapshot,
	type Scope
} from '../permissions/index.js';
import type { ResolvedConfig } from './config.js';
import { oauthErrorCode } from './error-code.js';

export interface CurrentSession {
	did: Did | null;
	session: OAuthSession | null;
	client: Client | null;
}

export interface LoginInput {
	handle?: string;
	signup?: boolean;
	/** Exact request; defaults to the configured scope. No implicit merging. */
	scope?: Scope;
	/** Local absolute path. Bound to this individual authorization flow. */
	returnTo?: string;
}

export interface PermissionInput {
	/** Additional request tokens. Permission-set references are kept intact. */
	scope: Scope;
	returnTo?: string;
	/** Concrete feature requirements, especially when requesting an include: scope. */
	requirements?: readonly Capability[];
	/** Explicit recovery for legacy sessions whose original request cannot be reconstructed. */
	previousScope?: Scope;
}

/** Upstream errors may contain an authorization URL or token: expose the error code only. */
function authorizationStartFailed(e: unknown): never {
	if (isHttpError(e)) throw e;
	const code = e instanceof OAuthResponseError ? oauthErrorCode(e.error) : undefined;
	error(400, { message: 'Unable to start authorization', ...(code ? { code } : {}) } as App.Error);
}

export function createApi(config: ResolvedConfig) {
	async function authorize(
		input: LoginInput,
		upgrade = false,
		details?: Pick<AuthorizationState, 'additionalScope' | 'requirements' | 'previousGrant'>
	): Promise<{ url: string }> {
		const event = getRequestEvent();
		if (input.signup && !config.signupPDS) error(403, 'Signup is not enabled');
		const scope = validateScope(
			input.scope ?? (upgrade ? config.scope : (config.scopeReplay?.login(config.scope) ?? config.scope)),
			config.scope
		);
		const current = await boundSession(event.cookies, config);
		const currentDid = current?.did ?? null;
		const identifier = input.handle ?? currentDid;
		if (!input.signup && !identifier) error(400, 'A handle is required when signed out');
		if (upgrade && (!currentDid || identifier !== currentDid))
			error(401, 'Sign in before requesting permissions');
		const sessionId = upgrade
			? await withSession(config, currentDid!, async (tx) => {
				const stored = await tx.get();
				if (!current || stored?.svelteAtprotoSessionId !== current.sessionId)
					error(401, 'Sign in before requesting permissions');
				return current.sessionId;
			}, { readOnly: true })
			: crypto.randomUUID();
		const browserBinding = createBrowserBinding();
		const flow: AuthorizationState = {
			kind: 'svelte-atproto/authorization',
			version: 1,
			requestedScope: scope,
			returnTo: safeReturnTo(input.returnTo),
			expectedDid:
				!input.signup && (!input.handle || upgrade) ? (currentDid ?? undefined) : undefined,
			upgrade,
			sessionId,
			browserBindingHash: await bindingHash(browserBinding),
			...details
		};
		const oauth = createOAuthClient(config);
		const target = input.signup
			? ({ type: 'pds', serviceUrl: config.signupPDS! } as const)
			: ({ type: 'account', identifier: identifier as ActorIdentifier } as const);
		const { url, stateId } = await oauth.authorize({
			target,
			scope: scope.join(' '),
			state: flow,
			prompt: input.signup ? 'create' : undefined
		});
		config.identity.network?.assertUrl(url);
		setFlowCookie(event.cookies, stateId, browserBinding, config.dev);
		return { url: url.toString() };
	}

	async function startLogin(input: LoginInput = {}): Promise<{ url: string }> {
		try {
			validateScope(input.scope ?? config.scope, config.scope);
		} catch (e) {
			error(400, e instanceof TypeError ? e.message : 'Invalid requested scope');
		}
		try {
			return await authorize(input);
		} catch (e) {
			authorizationStartFailed(e);
		}
	}

	function getSession(): CurrentSession {
		const locals = getRequestEvent().locals as unknown as CurrentSession;
		return {
			did: locals.did ?? null,
			session: locals.session ?? null,
			client: locals.client ?? null
		};
	}

	/** Current request's restored login partition and expiry (Unix ms), not authorization. */
	async function getLoginContext(): Promise<{ generation: string; expiresAt: number } | undefined> {
		let event;
		try {
			event = getRequestEvent();
		} catch {
			// No active SvelteKit request (for example, in a background job).
			return undefined;
		}
		return event && loginContext(event.locals, config);
	}

	async function getPermissions(options: { refresh?: boolean } = {}): Promise<PermissionSnapshot> {
		return permissionSnapshot(options);
	}

	async function permissionSnapshot(
		options: { refresh?: boolean },
		forReplay = false
	): Promise<PermissionSnapshot> {
		const { did, session } = getSession();
		if (!did || !session) return { did: null, requestedScope: null, grantedScope: [] };
		const none = { did: null, requestedScope: null, grantedScope: [] };
		const identity = await readSessionCookie(getRequestEvent().cookies, config);
		if (!identity || identity.did !== did) return none;
		// One store read after the token lookup answers both questions: is this still the
		// cookie's login, and what was requested.
		const read = async () =>
			(await config.resolveSessions().get(did)) as SessionWithHistory | undefined;
		let token;
		try {
			token = await session.getTokenInfo(options.refresh ? true : 'auto');
		} catch (e) {
			if ((await read())?.svelteAtprotoSessionId !== identity.sessionId) return none;
			throw e;
		}
		const stored = await read();
		if (stored?.svelteAtprotoSessionId !== identity.sessionId) return none;
		return {
			did,
			requestedScope: requestedScope(stored),
			// Decide replay from the same stored snapshot as the history, not older request locals.
			grantedScope: normalizeScope(forReplay ? stored.tokenSet.scope : token.scope)
		};
	}

	async function can(
		capability: Capability,
		options: { refresh?: boolean } = {}
	): Promise<boolean> {
		return hasCapability((await getPermissions(options)).grantedScope, capability);
	}

	async function requestPermissions(input: PermissionInput): Promise<{ url: string | null }> {
		const snapshot = await permissionSnapshot({}, !!config.scopeReplay);
		if (!snapshot.did) error(401, 'Sign in before requesting permissions');
		const additional = normalizeScope(input.scope);
		if (!additional.length) error(400, 'At least one scope is required');
		validateScope(['atproto', ...additional], config.scope);
		// An include: reference alone is never considered proof of its current contents.
		const satisfied = input.requirements?.length
			? input.requirements.every((c) => hasCapability(snapshot.grantedScope, c))
			: (config.scopeReplay?.covers ?? hasScopes)(snapshot.grantedScope, additional);
		// Requirements never stand in for an exact selection in the same request.
		if (satisfied && !config.scopeReplay?.exactMissing(snapshot.grantedScope, additional))
			return { url: null };
		const previous = input.previousScope ?? snapshot.requestedScope;
		const scope = upgradeScope({
			declared: config.scope,
			requested: snapshot.requestedScope,
			granted: snapshot.grantedScope,
			additional,
			previousScope: config.scopeReplay && previous !== null
				? config.scopeReplay.history(previous, snapshot.grantedScope)
				: input.previousScope
		});
		try {
			return await authorize({ scope, returnTo: input.returnTo }, true, {
				additionalScope: additional,
				// Use trusted history, never a caller's previousScope, for retirement evidence.
				previousGrant: config.scopeReplay?.conserved(snapshot.grantedScope, snapshot.requestedScope)
					?? snapshot.grantedScope,
				requirements: input.requirements
			});
		} catch (e) {
			authorizationStartFailed(e);
		}
	}

	/**
	 * Deletes the stored session, then revokes the grant at the authorization server, then clears
	 * the cookies. If the stored session could not be deleted, nothing is cleared and this throws
	 * 503: the account would otherwise stay usable through `restoreSession(did)` while the person
	 * believes they signed out. A failed revocation is logged and does not fail the logout.
	 *
	 * One case in between: the session was read under the lock and then the delete failed. The
	 * grant is still revoked at the authorization server, so the stored tokens stop working
	 * there, and the call still throws 503 with cookies and stored session left in place. The
	 * next request finds the grant gone and clears both; trying the logout again also works.
	 */
	async function logout(): Promise<{ ok: true }> {
		const event = getRequestEvent();
		forgetLogin(event.locals);
		const identity = await readSessionCookie(event.cookies, config);
		const did = identity?.did;
		if (identity && did) {
			// Delete under the lock, then revoke from a private copy: a slow authorization server
			// must not hold the lock. Revocation is attempted whenever the session was read, also
			// when deleting it then failed, and a failed revocation does not undo the deletion.
			let stored: SessionWithHistory | undefined;
			let deleted = true;
			try {
				await withSession(config, did, async (tx) => {
					const current = await tx.get();
					if (current?.svelteAtprotoSessionId !== identity.sessionId) return;
					stored = current;
					await tx.delete();
				}, { patient: true });
			} catch (e) {
				deleted = false;
				console.warn(
					`atproto-oauth: logout could not delete the stored session (${e instanceof Error ? e.name : typeof e})`
				);
			}
			if (stored) {
				try {
					let copy: SessionWithHistory | undefined = stored;
					await createOAuthClient(config, undefined, (_name, operation) => operation(), {
						store: {
							get: async () => copy,
							set: async (_did, next) => void (copy = next as SessionWithHistory),
							delete: async () => void (copy = undefined),
							clear: async () => void (copy = undefined)
						}
					}).revoke(did);
				} catch {
					console.warn('atproto-oauth: session revocation failed');
				}
			}
			if (!deleted) error(503, 'Unable to sign out. Try again.');
		}
		clearAuthCookies(event.cookies);
		return { ok: true };
	}

	/**
	 * Restores the stored session of any account, whoever is making the request (a bot run, a
	 * guest redeeming an invite). It is not tied to a cookie and does no authorization: decide
	 * first whether this request may act as that account, and never hand the result to a client.
	 *
	 * Resolves `null` when there is no usable grant (never signed in, signed out, revoked,
	 * expired). Throws when that is not known, for example on a network or storage failure or
	 * when the session lock is busy: retry those.
	 *
	 * The returned session stays tied to the grant it was restored from: after a new login or a
	 * permission upgrade its requests fail, and it never touches the grant that replaced its own.
	 * Restore again per request instead of keeping it.
	 *
	 * Safe next to the account's own requests only as far as the session store is: use a store
	 * with its own lock (`cloudflareD1Sessions`) on multi-instance deployments.
	 */
	async function restoreSession(
		did: Did,
		options: { refresh?: boolean } = {}
	): Promise<{ did: Did; session: OAuthSession; client: Client } | null> {
		if (!isDid(did)) throw new TypeError('Expected a DID');
		try {
			const session = await createOAuthClient(config, undefined, undefined, {
				pinned: true
			}).restore(did, {
				refresh: options.refresh ? true : 'auto'
			});
			return { did, session, client: new Client({ handler: session }) };
		} catch (e) {
			if (
				!(e instanceof TokenRefreshError) && !(e instanceof TokenInvalidError) &&
				!(e instanceof TokenRevokedError) && !(e instanceof AuthMethodUnsatisfiableError)
			) throw e;
			// The SDK also reports a failed store read as a missing session; ask the store itself.
			if (await config.resolveSessions().get(did)) throw e;
			return null;
		}
	}

	/**
	 * When an account's stored grant was issued and last refreshed, and an estimate of how long
	 * it stays usable. Reads storage only: no refresh, no network. `null` when nothing is stored.
	 * Like `restoreSession`, it does no authorization and is not limited to the signed-in
	 * account: never expose it, or its result, to someone who may not know about that account.
	 */
	async function getGrantInfo(did: Did): Promise<GrantInfo | null> {
		if (!isDid(did)) throw new TypeError('Expected a DID');
		const stored = (await config.resolveSessions().get(did)) as SessionWithHistory | undefined;
		return stored ? grantInfo(did, stored, config.grantLifetimes) : null;
	}

	return {
		startLogin, logout, getSession, getLoginContext, getPermissions, can, requestPermissions,
		restoreSession, getGrantInfo
	};
}

export type Api = ReturnType<typeof createApi>;
