/** An OAuth `error` value that is safe to hand to the app: a short code, never free text. */
export function oauthErrorCode(value: unknown): string | undefined {
	return typeof value === 'string' && /^[a-z0-9_]{1,64}$/.test(value) ? value : undefined;
}
