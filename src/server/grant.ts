import type { Did } from '@atcute/lexicons';
import { normalizeScope } from '../permissions/index.js';
import type { SessionWithHistory } from './authorization.js';

const DAY = 24 * 60 * 60 * 1000;
const YEAR = 365.25 * DAY;

export interface GrantLifetimes {
	/** Longest time a grant lives after it was issued, however often it is refreshed (ms). */
	session: number;
	/** Longest time between two refreshes before the refresh token stops working (ms). */
	refresh: number;
}

/**
 * What the reference PDS (`@atproto/oauth-provider`, also used by bsky.social) applied when this
 * was written: 2 years / 3 months for confidential clients, 2 weeks / 2 weeks for public ones
 * (which includes the loopback client used in development). Servers do not publish these values.
 */
export function referenceGrantLifetimes(confidential: boolean): GrantLifetimes {
	return confidential ? { session: 2 * YEAR, refresh: YEAR / 4 } : { session: 14 * DAY, refresh: 14 * DAY };
}

export type GrantLifetimesOption = (grant: {
	issuer: string;
	confidential: boolean;
}) => Partial<GrantLifetimes> | undefined;

/** How long a stored grant can be expected to stay usable. Read the field docs: half of this is known, half assumed. */
export interface GrantInfo {
	did: Did;
	/** Known. The authorization server that issued the grant. */
	issuer: string;
	/** Known as of the last token response. */
	scope: string[];
	/** Known. Confidential clients get longer lifetimes from the reference PDS. */
	confidential: boolean;
	/** Known (this server's clock). `null` for a session stored before this was recorded. */
	issuedAt: Date | null;
	/** Known (this server's clock). Last time tokens were issued or refreshed. `null` as above. */
	refreshedAt: Date | null;
	/** Known: reported by the authorization server. Not the lifetime of the grant. */
	accessTokenExpiresAt: Date | null;
	/** Known. Without a refresh token the grant ends with the access token. */
	refreshable: boolean;
	/** Assumed, not reported by the server: the limits used for `estimate`. */
	assumed: GrantLifetimes & { source: 'reference-pds' | 'configured' };
	/**
	 * Estimates from the assumed limits. A user or server can end a grant at any time, a server
	 * can apply other limits, and a refresh can fail. Never treat these as a guarantee.
	 */
	estimate: {
		/** Issue time plus the session limit. Refreshing does not move it. `null` if unknown. */
		sessionEndsAt: Date | null;
		/** Last refresh plus the refresh limit. Each refresh moves it. `null` if unknown. */
		refreshableUntil: Date | null;
		/**
		 * Until when the grant probably works if nothing refreshes it from now on: the earlier of
		 * the two above, or the access token's expiry when there is no refresh token. `null` when
		 * the times needed are unknown, as for a session stored before they were recorded: the
		 * issue time is only learned at the next sign-in (a refresh records `refreshedAt` only).
		 */
		usableUntil: Date | null;
		/**
		 * The same, if the grant is refreshed whenever needed: the session limit, as long as no
		 * gap between refreshes exceeds the refresh limit.
		 */
		usableUntilIfRefreshed: Date | null;
	};
}

const date = (ms: number | undefined | null): Date | null =>
	typeof ms === 'number' && Number.isFinite(ms) ? new Date(ms) : null;

export function grantInfo(
	did: Did,
	stored: SessionWithHistory,
	configured?: GrantLifetimesOption
): GrantInfo {
	const { tokenSet } = stored;
	const confidential = stored.authMethod?.method === 'private_key_jwt';
	const override = configured?.({ issuer: tokenSet.iss, confidential });
	const reference = referenceGrantLifetimes(confidential);
	const valid = (value: number | undefined): value is number =>
		typeof value === 'number' && Number.isFinite(value) && value > 0;
	const assumed = {
		session: valid(override?.session) ? override.session : reference.session,
		refresh: valid(override?.refresh) ? override.refresh : reference.refresh,
		source: valid(override?.session) || valid(override?.refresh)
			? ('configured' as const) : ('reference-pds' as const)
	};
	const times = stored.svelteAtprotoGrant;
	const refreshable = !!tokenSet.refresh_token;
	const accessTokenExpiresAt = date(tokenSet.expires_at);
	const sessionEndsAt = date(times?.issuedAt !== undefined ? times.issuedAt + assumed.session : null);
	const refreshableUntil = date(
		times?.refreshedAt !== undefined ? times.refreshedAt + assumed.refresh : null
	);
	const earlier = (a: Date | null, b: Date | null) => (a && b ? (a < b ? a : b) : null);
	return {
		did,
		issuer: tokenSet.iss,
		scope: normalizeScope(tokenSet.scope),
		confidential,
		issuedAt: date(times?.issuedAt),
		refreshedAt: date(times?.refreshedAt),
		accessTokenExpiresAt,
		refreshable,
		assumed,
		estimate: {
			sessionEndsAt: refreshable ? sessionEndsAt : null,
			refreshableUntil: refreshable ? refreshableUntil : null,
			usableUntil: refreshable ? earlier(sessionEndsAt, refreshableUntil) : accessTokenExpiresAt,
			usableUntilIfRefreshed: refreshable ? sessionEndsAt : accessTokenExpiresAt
		}
	};
}
