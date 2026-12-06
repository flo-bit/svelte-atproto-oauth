import { error } from '@sveltejs/kit';
import { getRequestEvent } from '$app/server';
import { Client } from '@atcute/client';
import type { ActorIdentifier, Did } from '@atcute/lexicons';
import { isDid } from '@atcute/lexicons/syntax';
import {
	AuthMethodUnsatisfiableError,
	OAuthCallbackError,
	OAuthResponseError,
	TokenInvalidError,
	TokenRefreshError,
	TokenRevokedError,
	type OAuthClient,
	type OAuthClientStores,
	type OAuthSession,
	type Store,
	type StoredSession,
	type StoredState,
	MemoryStore
} from '@atcute/oauth-node-client';
import { normalizeScope, safeReturnTo, validateScope, type Scope } from '../permissions/index.js';
import type { SessionWithHistory } from './authorization.js';
import type { AnyStore, KeyListing, ResolvedConfig, ResolvedDelegated } from './config.js';
import { oauthErrorCode } from './error-code.js';
import {
	bindingHash,
	createBrowserBinding,
	flowCookieName,
	matchesFlowCookie,
	setFlowCookie
} from './flow-cookie.js';
import { referenceGrantLifetimes } from './grant.js';
import { delegatedRequestLock } from './lock.js';
import { buildOAuthClient, wireSessions } from './oauth.js';
import { boundSession, pinnedStore, readSessionCookie } from './session-cookie.js';
import {
	SESSION_COORDINATOR,
	sessionCoordinator,
	withStoredSession,
	type SessionCoordinator
} from './session-lock.js';

/** What `delegated.accept` is given: a new grant that is not stored yet. */
export interface DelegatedGrant {
	/** The signed-in person who started the flow and is finishing it. */
	owner: Did;
	/** The account that was authorized. */
	account: Did;
	/** What the authorization server granted. */
	scope: string[];
	/** What `start()` asked for. */
	requestedScope: string[];
	/** The `state` given to `start()`. */
	state: unknown;
	/**
	 * The authorization server's answer to the code exchange, without the tokens. Servers may add
	 * fields of their own here (a group host names the approving member).
	 */
	tokenResponse: Readonly<Record<string, unknown>>;
	/** The new session, held in memory only. Usable for requests the decision depends on. */
	session: OAuthSession;
	client: Client;
}

/** `true` keeps the grant. `false` or `{ reject }` revokes it; `reject` is handed back in the result. */
export type DelegatedDecision = boolean | { reject: unknown };

export type DelegatedFailure =
	/** Unknown, expired or already used state, or another browser than the one that started. Nothing was consumed. */
	| 'invalid_state'
	/** Nobody is signed in in this browser any more. The state is spent. */
	| 'signed_out'
	/** Someone else is signed in than the person who started the flow. The state is spent. */
	| 'owner_mismatch'
	/** The person declined at the authorization server. */
	| 'denied'
	/** The authorization server refused. `code` has its OAuth error code, if any. */
	| 'failed'
	/** No answer from the authorization server, or the session could not be stored. Try again. */
	| 'unavailable'
	/** Another account was authorized than the one asked for. The grant was revoked. */
	| 'account_mismatch'
	/** `accept` did not keep the grant. It was revoked; `rejection` has the hook's value. */
	| 'rejected';

export type DelegatedResult =
	| {
			ok: true;
			owner: Did;
			account: Did;
			/** What the authorization server granted. */
			scope: string[];
			returnTo?: string;
			state?: unknown;
	  }
	| {
			ok: false;
			reason: DelegatedFailure;
			/** The account the flow was started for, once the state was read. */
			account?: Did;
			/** OAuth error code reported by the authorization server (never its description). */
			code?: string;
			/** With `account_mismatch`: the account that was authorized instead. */
			authorized?: Did;
			/** What `accept` returned in `{ reject }`. */
			rejection?: unknown;
			/**
			 * `owner`, `returnTo` and `state` are present only when the person who started the flow
			 * is the one finishing it.
			 */
			owner?: Did;
			returnTo?: string;
			state?: unknown;
	  };

export interface DelegatedSession {
	/** The account this session acts as. */
	did: Did;
	/** The signed-in person it is stored for. */
	owner: Did;
	session: OAuthSession;
	client: Client;
}

export interface DelegatedStartInput {
	/** DID or handle of the account to act as. Its own authorization server is used. */
	account: string;
	/** Exact request; defaults to `delegated.scope`, and must be within it. */
	scope?: Scope;
	/** Local absolute path, handed back by `finish()` to the person who started the flow. */
	returnTo?: string;
	/** Any JSON value of yours, kept server-side with the flow and handed back when it finishes. */
	state?: unknown;
}

/** Stored inside the OAuth SDK's single-use state. Never accepted by the main callback. */
interface DelegatedState {
	kind: 'svelte-atproto/delegated';
	version: 1;
	owner: Did;
	requestedScope: string[];
	returnTo?: string;
	browserBindingHash: string;
	appState?: unknown;
}

const PREFIX = 'delegated:';
/** The reference PDS ends a public client's grant (the dev loopback client is one) after 2 weeks. */
const PUBLIC_CLIENT_TTL_MS = referenceGrantLifetimes(false).refresh;

/** How long a session stored or refreshed now stays usable here. */
const lifetime = (session: StoredSession, ttlMs: number) =>
	session.authMethod?.method === 'private_key_jwt' ? ttlMs : Math.min(ttlMs, PUBLIC_CLIENT_TTL_MS);
const TOKEN_FIELDS = new Set(['access_token', 'refresh_token', 'id_token']);

function delegatedState(value: unknown): DelegatedState | null {
	if (!value || typeof value !== 'object') return null;
	const state = value as Partial<DelegatedState>;
	if (
		state.kind !== 'svelte-atproto/delegated' ||
		state.version !== 1 ||
		!isDid(state.owner) ||
		typeof state.browserBindingHash !== 'string' ||
		!Array.isArray(state.requestedScope) ||
		state.requestedScope.some((s) => typeof s !== 'string')
	)
		return null;
	return state as DelegatedState;
}

/** A DID holds no `/`, so owner and account cannot run into each other. */
const sessionKey = (owner: Did, account: Did) => `${PREFIX}${owner}/${account}`;

/**
 * One owner's delegated sessions as the DID-keyed store the SDK expects. Keys never look like a
 * DID, so nothing that restores a main session (the `did` cookie, `restoreSession`) can reach
 * one, also when both kinds share a store. A store's own lock is passed through per key.
 */
function ownerStore(raw: AnyStore, owner: Did): Store<Did, StoredSession> {
	const store: Store<Did, StoredSession> & { [SESSION_COORDINATOR]?: SessionCoordinator } = {
		get: (account, options) => raw.get(sessionKey(owner, account), options),
		set: (account, session) => raw.set(sessionKey(owner, account), session),
		delete: (account) => raw.delete(sessionKey(owner, account)),
		async clear() {
			throw new Error('atproto-oauth: cannot clear delegated sessions');
		}
	};
	const coordinator = sessionCoordinator(raw);
	if (coordinator) {
		store[SESSION_COORDINATOR] = {
			leaseMs: coordinator.leaseMs,
			begin: (account, options) => coordinator.begin(sessionKey(owner, account) as Did, options)
		};
	}
	return store;
}

/** Delegated sign-in state lives under its own keys: the main callback finds nothing there. */
function stateStore(config: ResolvedConfig): Store<string, StoredState> {
	const raw = config.resolveStates();
	return {
		get: (id, options) => raw.get(PREFIX + id, options),
		set: (id, state) => raw.set(PREFIX + id, state),
		delete: (id) => raw.delete(PREFIX + id),
		async clear() {
			throw new Error('atproto-oauth: cannot clear delegated sign-in state');
		}
	};
}

/** A stored record counts only for the owner and account it names, and until it expires. */
function usable(
	stored: SessionWithHistory | undefined,
	owner: Did,
	account: Did
): stored is SessionWithHistory {
	const mark = stored?.svelteAtprotoDelegated;
	return (
		!!stored && mark?.version === 1 && mark.owner === owner &&
		stored.tokenSet?.sub === account &&
		Number.isFinite(mark.expiresAt) && mark.expiresAt > Date.now()
	);
}

/**
 * Keeps owner, expiry and grant times on the record across the SDK's refreshes, and hides a
 * record that expired or is not this owner's. A refresh never creates a record: when the session
 * was removed meanwhile the write fails, and the SDK revokes the token it just received.
 */
function markedSessions(
	store: Store<Did, StoredSession>,
	owner: Did,
	ttlMs: number
): Store<Did, StoredSession> {
	const snapshots = new Map<Did, SessionWithHistory>();
	const read = async (account: Did) => {
		const stored = (await store.get(account)) as SessionWithHistory | undefined;
		return usable(stored, owner, account) ? stored : undefined;
	};
	return {
		async get(account) {
			const stored = await read(account);
			if (stored) snapshots.set(account, stored);
			else snapshots.delete(account);
			return stored;
		},
		delete: (account) => store.delete(account),
		clear: () => store.clear(),
		async set(account, session) {
			let previous: SessionWithHistory | undefined;
			try {
				previous = await read(account);
			} catch {
				// The refresh has spent the old token: keep the new one with what was last read.
				previous = snapshots.get(account);
			}
			if (!previous) throw new Error('atproto-oauth: delegated session is gone');
			const rotated =
				previous.tokenSet.refresh_token !== session.tokenSet.refresh_token ||
				previous.tokenSet.access_token !== session.tokenSet.access_token;
			const now = Date.now();
			await store.set(account, {
				...session,
				...(previous.svelteAtproto ? { svelteAtproto: previous.svelteAtproto } : {}),
				svelteAtprotoGrant: {
					...previous.svelteAtprotoGrant,
					...(rotated ? { refreshedAt: now } : {})
				},
				// Counted from the last refresh, as the authorization server counts.
				svelteAtprotoDelegated: rotated
					? { version: 1, owner, expiresAt: now + lifetime(session, ttlMs) }
					: previous.svelteAtprotoDelegated
			} as SessionWithHistory);
		}
	};
}

/** Sessions held for one call only, never stored. */
function heldSessions(entries: [Did, StoredSession][] = []) {
	const held = new Map<Did, StoredSession>(entries);
	const store: Store<Did, StoredSession> = {
		get: (did) => held.get(did),
		set: (did, session) => void held.set(did, session),
		delete: (did) => void held.delete(did),
		clear: () => held.clear()
	};
	return { held, store };
}

const isGone = (e: unknown) =>
	e instanceof TokenRefreshError || e instanceof TokenInvalidError ||
	e instanceof TokenRevokedError || e instanceof AuthMethodUnsatisfiableError;

const errorName = (e: unknown) => (e instanceof Error ? e.name : typeof e);

export function createDelegated(config: ResolvedConfig) {
	function settings(): ResolvedDelegated {
		if (!config.delegated)
			throw new Error(
				'atproto-oauth: delegated sessions are not configured. ' +
					'Set `delegated: { scope }` in createAtprotoAuth().'
			);
		return config.delegated;
	}

	// A client is built per call. What it learns about servers (public metadata, DPoP nonces) is
	// kept for this auth instance, so a restore does not ask the authorization server each time.
	// Entries expire when read; no timers.
	const cache = () => new MemoryStore<string, never>({ maxSize: 100, ttl: 60_000 });
	const discovery = { asMetadata: cache(), prMetadata: cache(), dpopNonces: cache() };

	function build(
		d: ResolvedDelegated,
		wiring: Parameters<typeof buildOAuthClient>[2]
	): OAuthClient {
		return buildOAuthClient(config, d, wiring, {
			states: stateStore(config),
			...discovery
		} as Omit<OAuthClientStores, 'sessions'>);
	}

	/** The client for one owner's stored sessions. */
	function ownerClient(d: ResolvedDelegated, owner: Did, pinned = false): OAuthClient {
		return build(
			d,
			wireSessions(
				ownerStore(d.resolveSessions(), owner),
				(store) => markedSessions(pinned ? pinnedStore(store) : store, owner, d.sessionTtlMs),
				delegatedRequestLock(config, owner),
				d.fetch
			)
		);
	}

	/** A client that holds exactly the sessions given, in memory. Nothing it does is stored. */
	function privateClient(
		d: ResolvedDelegated,
		store: Store<Did, StoredSession>,
		fetch = d.fetch
	): OAuthClient {
		return build(d, { sessions: store, requestLock: (_name, operation) => operation(), fetch });
	}

	/**
	 * The signed-in person of this request. Everything here is filed under and looked up for that
	 * DID only; there is no way to name another owner.
	 */
	async function currentOwner(verify = false): Promise<Did | null> {
		const event = getRequestEvent();
		if (!verify) {
			const identity = await readSessionCookie(event.cookies, config);
			if (!identity) return null;
			// Set by `handle`: the cookie's session was restored (or was not) for this request.
			const restored = (event.locals as { did?: unknown }).did;
			if (restored !== undefined) return restored === identity.did ? identity.did : null;
		}
		return (await boundSession(event.cookies, config))?.did ?? null;
	}

	async function read(
		d: ResolvedDelegated,
		owner: Did,
		account: Did
	): Promise<SessionWithHistory | undefined> {
		const stored = (await d.resolveSessions().get(sessionKey(owner, account))) as
			| SessionWithHistory
			| undefined;
		return usable(stored, owner, account) ? stored : undefined;
	}

	/** Best effort, through a client that holds only this one session. Never throws. */
	async function revokeGrant(d: ResolvedDelegated, account: Did, session: StoredSession) {
		try {
			await privateClient(d, heldSessions([[account, session]]).store).revoke(account);
		} catch (e) {
			// SDK errors can carry URLs or tokens; the class name is safe.
			console.warn(`atproto-oauth: delegated session revocation failed (${errorName(e)})`);
		}
	}

	async function start(input: DelegatedStartInput): Promise<{ url: string }> {
		const d = settings();
		const event = getRequestEvent();
		const owner = await currentOwner(true);
		if (!owner) error(401, 'Sign in before authorizing another account');
		if (!input || typeof input.account !== 'string' || !input.account.trim())
			error(400, 'An account is required');
		let scope: string[];
		try {
			scope = validateScope(input.scope ?? d.scope, d.scope);
		} catch (e) {
			error(400, e instanceof TypeError ? e.message : 'Invalid requested scope');
		}
		const binding = createBrowserBinding();
		const returnTo = safeReturnTo(input.returnTo);
		const flow: DelegatedState = {
			kind: 'svelte-atproto/delegated',
			version: 1,
			owner,
			requestedScope: scope,
			browserBindingHash: await bindingHash(binding),
			...(returnTo ? { returnTo } : {}),
			...(input.state !== undefined ? { appState: input.state } : {})
		};
		try {
			const { url, stateId } = await ownerClient(d, owner).authorize({
				target: { type: 'account', identifier: input.account.trim() as ActorIdentifier },
				scope: scope.join(' '),
				state: flow
			});
			d.identity.network?.assertUrl(url);
			setFlowCookie(event.cookies, stateId, binding, config.dev);
			return { url: url.toString() };
		} catch (e) {
			// Upstream errors may contain an authorization URL or token: expose the code only.
			const code = e instanceof OAuthResponseError ? oauthErrorCode(e.error) : undefined;
			error(400, {
				message: 'Unable to start authorization',
				...(code ? { code } : {})
			} as App.Error);
		}
	}

	async function complete(params: URLSearchParams): Promise<DelegatedResult> {
		const d = settings();
		const event = getRequestEvent();
		const id = params.get('state');
		let stored: StoredState | undefined;
		try {
			stored = id ? await stateStore(config).get(id) : undefined;
		} catch {
			return { ok: false, reason: 'unavailable' };
		}
		const flow = delegatedState(stored?.userState);
		const account = stored?.sub;
		// As in the main callback: a request from another browser must not spend the state.
		if (
			!id || !stored || !flow || !isDid(account) ||
			!Number.isFinite(stored.expiresAt) || stored.expiresAt <= Date.now() ||
			!(await matchesFlowCookie(event.cookies, id, flow.browserBindingHash, config.dev))
		)
			return { ok: false, reason: 'invalid_state' };
		let owner: Did | null;
		try {
			owner = await currentOwner(true);
		} catch {
			// Nothing is spent: the same browser can try again.
			return { ok: false, reason: 'unavailable', account };
		}
		event.cookies.delete(flowCookieName(id, config.dev)!, { path: '/' });
		if (owner !== flow.owner) {
			// Single use, as the code exchange would have made it.
			try {
				await stateStore(config).delete(id);
			} catch {
				// It expires on its own.
			}
			return { ok: false, reason: owner ? 'owner_mismatch' : 'signed_out', account };
		}
		const mine = {
			owner,
			...(flow.returnTo ? { returnTo: flow.returnTo } : {}),
			...(flow.appState !== undefined ? { state: flow.appState } : {})
		};

		// The code is exchanged by a client that keeps the new session in memory. Until `accept`
		// agreed and the session is stored, whatever the owner already holds is not touched.
		const { held, store } = heldSessions();
		let tokenResponse: Record<string, unknown> = {};
		const base = d.fetch;
		const watch: typeof globalThis.fetch = async (input, init) => {
			const request = new Request(input, init);
			const exchange =
				request.method === 'POST' &&
				request.headers.get('content-type')?.toLowerCase()
					.startsWith('application/x-www-form-urlencoded') === true &&
				new URLSearchParams(await request.clone().text()).get('grant_type') ===
					'authorization_code';
			const response = await (base ? base(request) : globalThis.fetch(request));
			if (exchange && response.ok) {
				const answer: unknown = await response.clone().json().catch(() => null);
				if (answer && typeof answer === 'object' && !Array.isArray(answer))
					tokenResponse = Object.fromEntries(
						Object.entries(answer).filter(([name]) => !TOKEN_FIELDS.has(name))
					);
			}
			return response;
		};
		const approval = privateClient(d, store, watch);
		const discard = async (did: Did) => {
			try {
				await approval.revoke(did);
			} catch (e) {
				console.warn(`atproto-oauth: delegated grant revocation failed (${errorName(e)})`);
			}
		};

		let session: OAuthSession;
		try {
			({ session } = await approval.callback(params));
		} catch (e) {
			const failed = (reason: DelegatedFailure, code?: string): DelegatedResult => ({
				ok: false, reason, account, ...(code ? { code } : {}), ...mine
			});
			if (e instanceof OAuthCallbackError) {
				// The SDK has already revoked a grant for another account than the state names.
				const authorized = tokenResponse.sub;
				if (isDid(authorized) && authorized !== account)
					return { ...failed('account_mismatch'), authorized } as DelegatedResult;
				const code = oauthErrorCode(e.error);
				return failed(code === 'access_denied' ? 'denied' : 'failed', code);
			}
			// A server error at the token step is no answer to the request.
			if (e instanceof OAuthResponseError && e.status < 500)
				return failed('failed', oauthErrorCode(e.error));
			return failed('unavailable');
		}
		const granted = held.get(session.did as Did);
		if (session.did !== account || !granted) {
			await discard(session.did as Did);
			return {
				ok: false, reason: 'account_mismatch', account, authorized: session.did as Did, ...mine
			};
		}
		const scope = normalizeScope(granted.tokenSet.scope);

		if (d.accept) {
			let decision: DelegatedDecision;
			try {
				decision = await d.accept({
					owner, account, scope,
					requestedScope: flow.requestedScope,
					state: flow.appState,
					tokenResponse,
					session,
					client: new Client({ handler: session })
				});
			} catch (e) {
				await discard(account);
				throw e;
			}
			if (decision !== true) {
				await discard(account);
				return {
					ok: false, reason: 'rejected', account,
					...(decision && typeof decision === 'object' ? { rejection: decision.reject } : {}),
					...mine
				};
			}
		}

		// The hook may have used the session; store it as it is now.
		const current = held.get(account);
		const now = Date.now();
		let replaced: SessionWithHistory | undefined;
		try {
			if (!current) throw new Error('atproto-oauth: the new session was not held');
			const record: SessionWithHistory = {
				...current,
				svelteAtproto: { version: 1, requestedScope: flow.requestedScope },
				svelteAtprotoGrant: { issuedAt: now, refreshedAt: now },
				svelteAtprotoDelegated: {
					version: 1, owner, expiresAt: now + lifetime(current, d.sessionTtlMs)
				}
			};
			await withStoredSession(
				ownerStore(d.resolveSessions(), owner),
				delegatedRequestLock(config, owner),
				account,
				async (tx) => {
					const previous = await tx.get();
					await tx.set(record);
					replaced = previous;
				},
				{ patient: true }
			);
		} catch (e) {
			console.warn(`atproto-oauth: delegated session could not be stored (${errorName(e)})`);
			await discard(account);
			return { ok: false, reason: 'unavailable', account, ...mine };
		}
		// Only once the new session is stored: the grant it replaced must not stay live.
		if (replaced?.tokenSet) await revokeGrant(d, account, replaced);
		return { ok: true, account, scope, ...mine };
	}

	/**
	 * Finishes a flow, from your own route at `delegated.redirectPath`. Sets no session
	 * cookie: the browser stays signed in as the person. Resolves with the outcome and throws
	 * only what `accept` threw.
	 */
	async function finish(params?: URLSearchParams): Promise<DelegatedResult> {
		settings();
		const query = params ?? getRequestEvent().url.searchParams;
		// As for the main callback: two requests with one state exchange the code once.
		return delegatedRequestLock(config, null)(
			`oauth-state-${query.get('state') ?? 'missing'}`,
			() => complete(query)
		);
	}

	/**
	 * The accounts the signed-in person holds a session for, without restoring any. Empty when
	 * nobody is signed in. An entry means a session is stored, not that it still works.
	 */
	async function list(): Promise<Did[]> {
		const d = settings();
		const owner = await currentOwner();
		if (!owner) return [];
		// Read here and nowhere in the store types: a store may have no `keys`, or one of its own.
		const store = d.resolveSessions() as AnyStore & Partial<KeyListing>;
		const prefix = `${PREFIX}${owner}/`;
		const cannotList = () =>
			new TypeError(
				'atproto-oauth: this session store cannot list delegated sessions. ' +
					'Add `keys(prefix: string): Promise<string[]>` to it (see the stores shipped with this package).'
			);
		if (typeof store.keys !== 'function') throw cannotList();
		const keys: unknown = await store.keys(prefix);
		if (!Array.isArray(keys)) throw cannotList();
		const accounts = [
			...new Set(
				keys
					.filter((key): key is string => typeof key === 'string')
					.filter((key) => key.startsWith(prefix))
					.map((key) => key.slice(prefix.length))
					.filter((account): account is Did => isDid(account))
			)
		].sort();
		const stored = await Promise.all(accounts.map((account) => read(d, owner, account)));
		return accounts.filter((_account, index) => stored[index]);
	}

	/** Whether the signed-in person holds a session for the account. One store read. */
	async function has(account: Did): Promise<boolean> {
		const d = settings();
		if (!isDid(account)) throw new TypeError('Expected a DID');
		const owner = await currentOwner();
		return !!owner && !!(await read(d, owner, account));
	}

	/**
	 * The signed-in person's session for the account, as an authenticated client. `null` when
	 * they hold none that is usable (never approved, removed, expired, revoked) or nobody is
	 * signed in; throws when that could not be determined (network or storage failure, busy
	 * lock). Restore per request and keep the result on the server.
	 *
	 * `refresh: true` forces a token refresh. `refresh: false` restores without one, also when
	 * the token is stale: the session refreshes itself at its first request, and a grant that
	 * has ended shows there instead of here.
	 */
	async function restore(
		account: Did,
		options: { refresh?: boolean } = {}
	): Promise<DelegatedSession | null> {
		const d = settings();
		if (!isDid(account)) throw new TypeError('Expected a DID');
		const owner = await currentOwner();
		if (!owner) return null;
		try {
			const session = await ownerClient(d, owner, true).restore(account, {
				refresh: options.refresh ?? 'auto'
			});
			return { did: account, owner, session, client: new Client({ handler: session }) };
		} catch (e) {
			if (!isGone(e)) throw e;
			// The SDK also reports a failed store read as a missing session; ask the store itself.
			const raw = ownerStore(d.resolveSessions(), owner);
			const stored = (await raw.get(account)) as SessionWithHistory | undefined;
			if (usable(stored, owner, account)) throw e;
			if (stored) {
				// Expired here: remove what is left, unless something new was stored meanwhile.
				await withStoredSession(raw, delegatedRequestLock(config, owner), account, async (tx) => {
					const now = await tx.get();
					if (now && !usable(now, owner, account)) await tx.delete();
				}).catch(() => {});
			}
			return null;
		}
	}

	/**
	 * Removes the signed-in person's session for the account and revokes its grant at the
	 * authorization server. A failed revocation is logged and does not fail the call. If the
	 * stored session could not be removed, throws 503 (the grant is revoked all the same).
	 */
	async function revoke(account: Did): Promise<void> {
		const d = settings();
		if (!isDid(account)) throw new TypeError('Expected a DID');
		const owner = await currentOwner();
		if (!owner) error(401, 'Sign in first');
		let stored: SessionWithHistory | undefined;
		let removed = true;
		try {
			await withStoredSession(
				ownerStore(d.resolveSessions(), owner),
				delegatedRequestLock(config, owner),
				account,
				async (tx) => {
					stored = await tx.get();
					if (stored) await tx.delete();
				},
				{ patient: true }
			);
		} catch (e) {
			removed = false;
			console.warn(`atproto-oauth: delegated session could not be removed (${errorName(e)})`);
		}
		// Outside the lock: a slow authorization server must not hold it.
		if (stored?.tokenSet) await revokeGrant(d, account, stored);
		if (!removed) error(503, 'Unable to remove the session. Try again.');
	}

	return {
		start, finish, list, has, restore, revoke,
		/** This client's metadata document, as served at `delegated.metadataPath`. */
		get metadata() {
			return privateClient(settings(), heldSessions().store).metadata;
		}
	};
}

export type DelegatedApi = ReturnType<typeof createDelegated>;
