import { DID } from './runtime.mjs';

/**
 * Replaces the scripted token endpoint with the reference PDS's refresh rules
 * (@atproto/oauth-provider, consumeRefreshToken/rotateToken): refresh tokens are single-use,
 * every refresh rotates, and presenting a used one deletes the whole grant.
 * A model written from the PDS source, not the PDS.
 */
export function pdsRules(t, { delay = 0 } = {}) {
	const grants = new Map();
	const stats = { refreshes: 0, replays: 0, tokenRequests: [] };
	let n = 0;
	const issue = (grant) => {
		if (grant.refresh) grant.used.add(grant.refresh);
		grant.refresh = `TEST-ONLY-refresh-${++n}`;
		grant.access = `TEST-ONLY-access-${n}`;
		return Response.json({
			sub: grant.did, scope: grant.scope, token_type: 'DPoP', expires_in: 3600,
			access_token: grant.access, refresh_token: grant.refresh
		});
	};
	const invalid = (description) =>
		Response.json({ error: 'invalid_grant', error_description: description }, { status: 400 });
	const base = t.fetch;
	t.fetch = async (url, options = {}) => {
		const request = url instanceof Request ? url : new Request(url, options);
		if (new URL(request.url).pathname !== '/token') return base(request);
		const body = new URLSearchParams(await request.text());
		t.requests.push({ path: '/token', body, headers: request.headers });
		if (body.get('grant_type') === 'authorization_code') {
			const value = t.tokens.get(body.get('code'));
			if (!value) return invalid('Invalid code');
			const grant = { did: value.did ?? DID, scope: value.scope, used: new Set() };
			grants.set(`grant-${++n}`, grant);
			return issue(grant);
		}
		const token = body.get('refresh_token');
		stats.tokenRequests.push(token);
		if (delay) {
			await new Promise((resolve, reject) => {
				const timer = setTimeout(resolve, delay);
				request.signal.addEventListener('abort', () => {
					clearTimeout(timer);
					reject(request.signal.reason);
				});
			});
		}
		for (const [id, grant] of grants) {
			if (grant.used.has(token)) {
				grants.delete(id);
				stats.replays++;
				return invalid('Refresh token replayed');
			}
			if (grant.refresh === token) {
				stats.refreshes++;
				return issue(grant);
			}
		}
		return invalid('Invalid refresh token');
	};
	return {
		stats,
		alive: (did = DID) => [...grants.values()].some((grant) => grant.did === did),
		current: (did = DID) => [...grants.values()].find((grant) => grant.did === did)
	};
}

/** A process-local lock like the library's default: one per simulated isolate. */
export function isolateLock() {
	const pending = new Map();
	return async (name, operation) => {
		const previous = pending.get(name);
		const current = (async () => {
			if (previous) await previous.catch(() => {});
			return operation();
		})();
		pending.set(name, current);
		try {
			return await current;
		} finally {
			if (pending.get(name) === current) pending.delete(name);
		}
	};
}

/**
 * Eventually consistent KV seen from several locations: a write is visible at once where it was
 * made and elsewhere only after `converge()`.
 */
export function eventualKV(locations = 2) {
	const views = Array.from({ length: locations }, () => new Map());
	const latest = new Map();
	const view = (i) => ({
		data: views[i],
		get: async (k) => structuredClone(views[i].get(k)),
		set: async (k, v) => {
			views[i].set(k, structuredClone(v));
			latest.set(k, structuredClone(v));
		},
		delete: async (k) => {
			views[i].delete(k);
			latest.set(k, undefined);
		},
		clear: async () => views[i].clear()
	});
	return {
		locations: views.map((_, i) => view(i)),
		converge() {
			for (const [k, v] of latest)
				for (const data of views) v === undefined ? data.delete(k) : data.set(k, structuredClone(v));
		}
	};
}
