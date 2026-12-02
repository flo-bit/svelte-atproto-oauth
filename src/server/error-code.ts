/**
 * Error codes defined by OAuth 2.0 (RFC 6749, 6750), PAR (RFC 9126), DPoP (RFC 9449), JAR
 * (RFC 9101), resource indicators (RFC 8707) and OpenID Connect. Authorization servers are
 * chosen by the person signing in, so anything else could be text of their choosing.
 */
const CODES = new Set([
	'access_denied', 'invalid_request', 'invalid_scope', 'invalid_client', 'invalid_grant',
	'unauthorized_client', 'unsupported_response_type', 'unsupported_grant_type', 'server_error',
	'temporarily_unavailable', 'invalid_token', 'insufficient_scope', 'invalid_target',
	'interaction_required', 'login_required', 'account_selection_required', 'consent_required',
	'invalid_request_uri', 'invalid_request_object', 'request_not_supported',
	'request_uri_not_supported', 'registration_not_supported', 'invalid_redirect_uri',
	'invalid_client_metadata', 'use_dpop_nonce', 'invalid_dpop_proof'
]);

/** An OAuth `error` value that is safe to hand to the app: a known code, never free text. */
export function oauthErrorCode(value: unknown): string | undefined {
	return typeof value === 'string' && CODES.has(value) ? value : undefined;
}
