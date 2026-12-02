// The reference PDS's token rules (@atproto/oauth-provider at 355b73380), as far as this library
// depends on them. Written from its source; not the PDS. Self-contained: also loaded in workerd.
//
// Modelled:
// - refresh tokens are single-use and rotate; presenting a used one deletes the whole grant
//   (TokenManager.consumeRefreshToken, "Refresh token replayed");
// - a grant is bound to the DPoP key of the request that created it; a refresh signed with
//   another key fails and deletes the grant (OAuthProvider.refreshTokenGrant, compareClientAuth);
// - the token endpoint and the resource server answer a proof without the current nonce with
//   `use_dpop_nonce`, before looking at the grant, so every new client sends each first request twice;
// - /revoke deletes the grant that the token belongs to, also for a refresh token that was
//   already used (TokenManager.findToken -> findTokenByRefreshToken), and always answers 200;
// - resource requests need the grant's current access token (the PDS keeps token state) and a
//   proof signed with the grant's key, else 401 `invalid_token`.
// Not modelled: signatures (a proof's key is read, not verified), `ath`, client authentication,
// token and grant expiry, and the entryway.

const json = (body, status = 200, headers = {}) =>
	new Response(JSON.stringify(body), {
		status,
		headers: { 'content-type': 'application/json', ...headers }
	});
const decode = (part) =>
	JSON.parse(atob(part.replace(/-/g, '+').replace(/_/g, '/')));

export function pdsModel({ nonce = 'TEST-ONLY-nonce' } = {}) {
	const grants = new Map();
	const stats = {
		tokenRequests: [], refreshes: 0, replays: 0, nonceChallenges: 0,
		revokeRequests: [], revoked: 0, resourceRequests: 0, keyMismatches: 0
	};
	let n = 0;

	/** The key and nonce of a DPoP proof. */
	function proof(request) {
		const value = request.headers.get('dpop');
		if (!value) return null;
		try {
			const [header, payload] = value.split('.');
			const { jwk } = decode(header);
			return { jkt: JSON.stringify([jwk.kty, jwk.crv, jwk.x, jwk.y]), nonce: decode(payload).nonce };
		} catch {
			return null;
		}
	}
	const invalidGrant = (description) =>
		json({ error: 'invalid_grant', error_description: description }, 400, { 'dpop-nonce': nonce });
	function issue(grant) {
		if (grant.refresh) grant.used.add(grant.refresh);
		grant.refresh = `TEST-ONLY-refresh-${++n}`;
		grant.access = `TEST-ONLY-access-${n}`;
		return json({
			sub: grant.did, scope: grant.scope, token_type: 'DPoP', expires_in: 3600,
			access_token: grant.access, refresh_token: grant.refresh
		}, 200, { 'dpop-nonce': nonce });
	}
	function find(token) {
		for (const [id, grant] of grants)
			if (grant.refresh === token || grant.access === token || grant.used.has(token)) return [id, grant];
		return [];
	}

	return {
		stats,
		grants,
		alive: (did) => [...grants.values()].some((grant) => grant.did === did),
		current: (did) => [...grants.values()].findLast((grant) => grant.did === did),
		/** A grant made without the authorization flow, bound to `jwk`. */
		create({ did, scope = 'atproto', jwk }) {
			const grant = { did, scope, used: new Set(), jkt: JSON.stringify([jwk.kty, jwk.crv, jwk.x, jwk.y]) };
			grants.set(`grant-${++n}`, grant);
			issue(grant);
			return grant;
		},
		/** `code` resolves an authorization code to `{ did, scope }`; `wait` delays a refresh. */
		async token(request, body, { code, wait } = {}) {
			const dpop = proof(request);
			if (!dpop) return json({ error: 'invalid_dpop_proof' }, 400);
			if (dpop.nonce !== nonce) {
				stats.nonceChallenges++;
				return json({ error: 'use_dpop_nonce' }, 400, { 'dpop-nonce': nonce });
			}
			if (body.get('grant_type') === 'authorization_code') {
				const value = code?.(body.get('code'));
				if (!value) return invalidGrant('Invalid code');
				const grant = { did: value.did, scope: value.scope, used: new Set(), jkt: dpop.jkt };
				grants.set(`grant-${++n}`, grant);
				return issue(grant);
			}
			const token = body.get('refresh_token');
			stats.tokenRequests.push(token);
			await wait?.(request);
			const [id, grant] = find(token);
			if (!grant || grant.access === token) return invalidGrant('Invalid refresh token');
			if (grant.refresh !== token) {
				grants.delete(id);
				stats.replays++;
				return invalidGrant('Refresh token replayed');
			}
			if (grant.jkt !== dpop.jkt) {
				grants.delete(id);
				stats.keyMismatches++;
				return invalidGrant('DPoP proof does not match the expected JKT');
			}
			stats.refreshes++;
			return issue(grant);
		},
		revoke(request, body) {
			const dpop = proof(request);
			if (dpop && dpop.nonce !== nonce) {
				stats.nonceChallenges++;
				return json({ error: 'use_dpop_nonce' }, 400, { 'dpop-nonce': nonce });
			}
			const token = body.get('token');
			stats.revokeRequests.push(token);
			const [id, grant] = find(token);
			if (grant && (!dpop || dpop.jkt === grant.jkt)) {
				grants.delete(id);
				stats.revoked++;
			}
			return new Response(null, { status: 200, headers: { 'dpop-nonce': nonce } });
		},
		/** Any request to the PDS made with an access token. */
		resource(request) {
			stats.resourceRequests++;
			const challenge = (error, description) =>
				json({ error, message: description }, 401, {
					'dpop-nonce': nonce,
					'www-authenticate': `DPoP error="${error}", error_description="${description}"`
				});
			const dpop = proof(request);
			const [scheme, token] = (request.headers.get('authorization') ?? '').split(' ');
			if (scheme !== 'DPoP' || !dpop) return challenge('invalid_token', 'DPoP proof required');
			if (dpop.nonce !== nonce) {
				stats.nonceChallenges++;
				return challenge('use_dpop_nonce', 'Authorization server requires nonce in DPoP proof');
			}
			const grant = [...grants.values()].find((candidate) => candidate.access === token);
			if (!grant) return challenge('invalid_token', 'Invalid token');
			if (grant.jkt !== dpop.jkt) {
				stats.keyMismatches++;
				return challenge('invalid_token', 'Invalid DPoP key binding');
			}
			return json({ did: grant.did, scope: grant.scope }, 200, { 'dpop-nonce': nonce });
		}
	};
}
