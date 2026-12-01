// Scripted authorization server with the reference PDS's refresh rules: single-use refresh
// tokens, rotation on every refresh, and a replayed token deletes the grant.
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
let grant = null;
let n = 0;
const stats = { tokenRequests: 0, refreshes: 0, replays: 0 };
const issue = () => {
	if (grant.refresh) grant.used.push(grant.refresh);
	grant.refresh = `TEST-ONLY-refresh-${++n}`;
	grant.access = `TEST-ONLY-access-${n}`;
	return { sub: 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa', scope: 'atproto', token_type: 'DPoP', expires_in: 3600, access_token: grant.access, refresh_token: grant.refresh };
};
export default {
	async fetch(request, env) {
		const path = new URL(request.url).pathname;
		if (path === '/.well-known/oauth-protected-resource')
			return Response.json({ resource: 'https://pds.example.com', authorization_servers: [metadata.issuer], bearer_methods_supported: ['header'] });
		if (path === '/.well-known/oauth-authorization-server') return Response.json(metadata);
		if (path === '/test/grant') {
			grant = { used: [] };
			Object.assign(stats, { tokenRequests: 0, refreshes: 0, replays: 0 });
			return Response.json(issue());
		}
		if (path === '/test/stats') return Response.json({ ...stats, alive: !!grant, current: grant?.refresh });
		if (path === '/token') {
			const token = new URLSearchParams(await request.text()).get('refresh_token');
			stats.tokenRequests++;
			await new Promise((r) => setTimeout(r, Number(env.DELAY_MS ?? 0)));
			if (grant?.used.includes(token)) {
				grant = null;
				stats.replays++;
				return Response.json({ error: 'invalid_grant', error_description: 'Refresh token replayed' }, { status: 400 });
			}
			if (grant?.refresh !== token) return Response.json({ error: 'invalid_grant' }, { status: 400 });
			stats.refreshes++;
			return Response.json(issue());
		}
		return new Response(null, { status: path === '/revoke' ? 200 : 404 });
	}
};
