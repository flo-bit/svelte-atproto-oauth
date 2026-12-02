import { DID } from './runtime.mjs';
import { pdsModel } from './pds-model.mjs';

/**
 * Replaces the scripted authorization server and PDS with a model of the reference PDS's rules
 * (see pds-model.mjs for what is and is not modelled). `delay` slows down refreshes.
 */
export function pdsRules(t, { delay = 0 } = {}) {
	const model = pdsModel();
	const options = { delay };
	const wait = (request) =>
		options.delay
			? new Promise((resolve, reject) => {
					const timer = setTimeout(resolve, options.delay);
					request.signal.addEventListener('abort', () => {
						clearTimeout(timer);
						reject(request.signal.reason);
					});
				})
			: undefined;
	const base = t.fetch;
	t.fetch = async (url, init = {}) => {
		const request = url instanceof Request ? url : new Request(url, init);
		const { hostname, pathname } = new URL(request.url);
		if (hostname === 'pds.example.com' && pathname.startsWith('/xrpc/')) return model.resource(request);
		if (pathname !== '/token' && pathname !== '/revoke') return base(request);
		const body = new URLSearchParams(await request.text());
		t.requests.push({ path: pathname, body, headers: request.headers });
		if (pathname === '/revoke') return model.revoke(request, body);
		return model.token(request, body, {
			wait,
			code: (code) => {
				const value = t.tokens.get(code);
				return value && { did: value.did ?? DID, scope: value.scope };
			}
		});
	};
	return {
		stats: model.stats,
		options,
		alive: (did = DID) => model.alive(did),
		current: (did = DID) => model.current(did)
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
