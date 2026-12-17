import {
	exactScope,
	hasExactScope,
	hasScopes,
	normalizeScope,
	preservesScopes,
	standaloneRpc,
	type Scope
} from '../permissions/index.js';

import type { AuthorizationState } from './authorization.js';

function rpcKey(token: string) {
	const rpc = standaloneRpc(token);
	return rpc && `${rpc.lxm} ${rpc.aud}`;
}

/**
 * Opt-in replay of optional standalone grants. `replayGrantedRpc` selects by decoded RPC method
 * and audience with coverage matching. `replayGrantedScopes` selects one exact permission each:
 * only a grant with the same exactScope identity counts, never a broader or partial one.
 * Requests always use the exact declared spelling.
 */
export function scopeReplay(
	rpcTokens: readonly string[] | undefined,
	exactTokens: readonly string[] | undefined,
	declared: string[]
) {
	if (!rpcTokens?.length && !exactTokens?.length) return undefined;
	const rpcSelected = new Set((rpcTokens ?? []).map((token) => {
		const id = rpcKey(token);
		if (!id) throw new TypeError('replayGrantedRpc requires standalone concrete RPC tokens');
		return id;
	}));
	const rpcExact = new Set((rpcTokens ?? []).map(exactScope));
	const exactSelected = new Set((exactTokens ?? []).map((token) => {
		const id = typeof token === 'string' && !/\s/.test(token) ? exactScope(token) : null;
		let decoded = '';
		try {
			decoded = decodeURIComponent(token);
		} catch {
			// exactScope already rejected it.
		}
		if (!id || decoded.includes('*'))
			throw new TypeError('replayGrantedScopes requires single exact permission tokens without wildcards');
		const rpc = rpcKey(token);
		if ((rpc && rpcSelected.has(rpc)) || rpcExact.has(id))
			throw new TypeError('A token cannot be selected by both replayGrantedRpc and replayGrantedScopes');
		return id;
	}));
	const rpcActive = new Map<string, string>();
	const exactActive = new Map<string, string>();
	for (const token of declared) {
		const rpc = rpcKey(token);
		if (rpc && rpcSelected.has(rpc)) rpcActive.set(rpc, token);
		const id = exactScope(token);
		if (id && exactSelected.has(id)) {
			if (exactActive.has(id))
				throw new TypeError(`replayGrantedScopes matches more than one declared scope: ${token}`);
			exactActive.set(id, token);
		}
	}
	type Selected = { exact: boolean; id: string };
	const select = (token: string): Selected | null => {
		const exact = exactScope(token);
		if (exact && exactSelected.has(exact)) return { exact: true, id: exact };
		const rpc = rpcKey(token);
		return rpc && rpcSelected.has(rpc) ? { exact: false, id: rpc } : null;
	};
	const held = (s: Selected, granted: Scope, token: string) =>
		s.exact ? hasExactScope(granted, token) : hasScopes(granted, token);
	const active = (s: Selected) => (s.exact ? exactActive : rpcActive).get(s.id);

	return {
		/** Default login request: declared scope without exact selections. */
		login(scope: string[]): string[] {
			return scope.filter((token) => {
				const id = exactScope(token);
				return !id || !exactSelected.has(id);
			});
		},
		/** Requested tokens the grant satisfies, using exact matching for exact selections. */
		covers(granted: Scope, tokens: Scope): boolean {
			return normalizeScope(tokens).every((token) => {
				const s = select(token);
				return s?.exact ? hasExactScope(granted, token) : hasScopes(granted, token);
			});
		},
		/** Whether any exact selection among tokens is not held exactly by the grant. */
		exactMissing(granted: Scope, tokens: Scope): boolean {
			return normalizeScope(tokens).some(
				(token) => select(token)?.exact && !hasExactScope(granted, token)
			);
		},
		/** Tokens other than exact selections, checked by the default rules. */
		rest(tokens: Scope): string[] {
			return normalizeScope(tokens).filter((token) => !select(token)?.exact);
		},
		/** preservesScopes, except an exact selection may come back in an equivalent spelling. */
		preserves(granted: Scope, previous: Scope): boolean {
			return normalizeScope(previous).every((token) =>
				select(token)?.exact ? hasExactScope(granted, token) : preservesScopes(granted, token)
			);
		},
		history(requested: Scope, granted: Scope): string[] {
			const result = normalizeScope(requested).flatMap((token) => {
				const s = select(token);
				if (!s) return [token];
				const current = declared.includes(token) ? token : active(s);
				return current && held(s, granted, token) ? [current] : [];
			});
			return [...new Set(result)];
		},
		// Check both ends of a carried grant. Only an explicit addition may be new.
		accepts(flow: AuthorizationState, latest: Scope): boolean {
			return flow.requestedScope.every((token) => {
				const s = select(token);
				if (!s) return true;
				if (!declared.includes(token)) return false;
				if (flow.additionalScope?.includes(token)) return true;
				return held(s, flow.previousGrant ?? [], token) && held(s, latest, token);
			});
		},
		// A matching expansion alone is not evidence that a selected grant was retired.
		// Never exempt a composite grant, or one still covered by another declaration.
		conserved(grant: Scope, history: string[] | null): string[] {
			const requested = new Set(
				(history ?? []).flatMap((token) => {
					const s = select(token);
					return s ? [`${s.exact} ${s.id}`] : [];
				})
			);
			return normalizeScope(grant).filter((token) => {
				const s = select(token);
				if (!s || !requested.has(`${s.exact} ${s.id}`)) return true;
				// An exact selection is still kept when another declaration covers it.
				return (s.exact && hasExactScope(declared, token)) || hasScopes(declared, token);
			});
		}
	};
}

export type ScopeReplay = ReturnType<typeof scopeReplay>;
