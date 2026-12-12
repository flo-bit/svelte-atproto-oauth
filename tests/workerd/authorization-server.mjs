// The authorization server and PDS as one Worker, with the reference PDS's token rules
// (tests/support/pds-model.mjs). State lives in this isolate.
import { pdsModel } from '../support/pds-model.mjs';

const DID = 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa';
const metadata = {
	issuer: 'https://as.example.com',
	authorization_endpoint: 'https://as.example.com/authorize',
	token_endpoint: 'https://as.example.com/token',
	pushed_authorization_request_endpoint: 'https://as.example.com/par',
	revocation_endpoint: 'https://as.example.com/revoke',
	response_types_supported: ['code'],
	grant_types_supported: ['authorization_code', 'refresh_token'],
	token_endpoint_auth_methods_supported: ['none', 'private_key_jwt'],
	token_endpoint_auth_signing_alg_values_supported: ['ES256'],
	code_challenge_methods_supported: ['S256'],
	dpop_signing_alg_values_supported: ['ES256'],
	require_pushed_authorization_requests: true,
	authorization_response_iss_parameter_supported: true,
	client_id_metadata_document_supported: true
};
let model = pdsModel();
let issuerRequests = 0;

export default {
	async fetch(request, env) {
		const { hostname, pathname } = new URL(request.url);
		if (pathname === '/.well-known/oauth-protected-resource')
			return Response.json({ resource: 'https://pds.example.com', authorization_servers: [metadata.issuer], bearer_methods_supported: ['header'] });
		if (pathname === '/.well-known/oauth-authorization-server') {
			issuerRequests++;
			return Response.json(metadata);
		}
		if (pathname === '/test/grant') {
			// A new grant bound to the given public key; counters start over.
			model = pdsModel();
			issuerRequests = 0;
			const grant = model.create({ did: DID, jwk: await request.json() });
			return Response.json({ access_token: grant.access, refresh_token: grant.refresh });
		}
		if (pathname === '/test/stats') {
			const { stats } = model;
			return Response.json({
				...stats, issuerRequests, tokenRequests: stats.tokenRequests.length, revokeRequests: stats.revokeRequests.length,
				alive: model.alive(DID), current: model.current(DID)?.refresh
			});
		}
		if (hostname === 'pds.example.com' && pathname.startsWith('/xrpc/')) return model.resource(request);
		if (pathname === '/token' || pathname === '/revoke') {
			const body = new URLSearchParams(await request.text());
			if (pathname === '/revoke') return model.revoke(request, body);
			return model.token(request, body, {
				wait: () => new Promise((resolve) => setTimeout(resolve, Number(env.DELAY_MS ?? 0)))
			});
		}
		return new Response(null, { status: 404 });
	}
};
