import { hasScopes, normalizeScope, standaloneRpc, type Scope } from '../permissions/index.js';

import type { AuthorizationState } from './authorization.js';

function key(token: string) {
	const rpc = standaloneRpc(token);
	return rpc && `${rpc.lxm} ${rpc.aud}`;
}

/** Match grants semantically, but send only the exact spelling from client metadata. */
export function rpcReplay(tokens: readonly string[] | undefined, declared: string[]) {
	if (!tokens?.length) return undefined;
	const selected = new Set(tokens.map((token) => {
		const id = key(token);
		if (!id) throw new TypeError('replayGrantedRpc requires standalone concrete RPC tokens');
		return id;
	}));
	const active = new Map<string, string>();
	for (const token of declared) {
		const id = key(token);
		if (id && selected.has(id)) active.set(id, token);
	}

	return {
		history(requested: Scope, granted: Scope): string[] {
			const result = normalizeScope(requested).flatMap((token) => {
				const id = key(token);
				if (!id || !selected.has(id)) return [token];
				const current = declared.includes(token) ? token : active.get(id);
				return current && hasScopes(granted, token) ? [current] : [];
			});
			return [...new Set(result)];
		},
		// Check both ends of a carried grant. Only an explicit addition may be new.
		accepts(flow: AuthorizationState, latest: Scope): boolean {
			return flow.requestedScope.every((token) => {
				const id = key(token);
				if (!id || !selected.has(id)) return true;
				if (!declared.includes(token)) return false;
				if (flow.additionalScope?.includes(token)) return true;
				return hasScopes(flow.previousGrant ?? [], token) && hasScopes(latest, token);
			});
		},
		// A matching expansion alone is not evidence that a standalone RPC was retired.
		// Never exempt a composite grant, or one still covered by another declaration.
		conserved(grant: Scope, history: string[] | null): string[] {
			const requested = new Set(history?.map(key));
			return normalizeScope(grant).filter((token) => {
				const id = key(token);
				return !id || !selected.has(id) || !requested.has(id) || hasScopes(declared, token);
			});
		}
	};
}

export type RpcReplay = ReturnType<typeof rpcReplay>;
