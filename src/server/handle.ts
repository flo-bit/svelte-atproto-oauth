import type { RequestEvent } from '@sveltejs/kit';
import type { Handle } from './kit.js';
import { building } from '$app/env';
import type { ResolvedConfig } from './config.js';
import { restoreSession } from './session.js';
import { createHandlers, type Handlers } from './handlers.js';
import { withCookieHeaders } from './response-cookies.js';

export function createHandle(config: ResolvedConfig): Handle {
	const handlers = createHandlers(config);

	return async ({ event, resolve }) => {
		// Skip OAuth routing during prerender / build. The OAuth client needs
		// real env wiring; constructing it during build would crash.
		if (!building) {
			const response = await withCookieHeaders(event, async () => {
				if (event.request.method === 'GET') {
					const intercepted = matchHandler(event, config, handlers);
					if (intercepted) return await intercepted as Response;
				}

				const restored = await restoreSession(event, config);
				// Loose cast — the user's App.Locals declaration controls the surface.
				const locals = event.locals as unknown as Record<string, unknown>;
				locals.session = restored.session;
				locals.client = restored.client;
				locals.did = restored.did;
				if (event.request.method === 'POST') {
					const intercepted = matchHandler(event, config, handlers);
					if (intercepted) return await intercepted as Response;
				}
				return undefined;
			});
			if (response) return response;
		}

		return resolve(event);
	};
}

function matchHandler(
	event: RequestEvent,
	config: ResolvedConfig,
	handlers: Handlers
): ReturnType<Handlers[keyof Handlers]> | undefined {
	const path = event.url.pathname;
	const method = event.request.method;

	if (method === 'GET') {
		if (path === config.metadataPath) return handlers.metadata(event);
		if (path === config.jwksPath) return handlers.jwks(event);
		if (path === config.redirectPath) return handlers.callback(event);
		if (config.delegated) {
			if (path === config.delegated.metadataPath) return handlers.delegatedMetadata(event);
			if (config.delegated.mountCallback && path === config.delegated.redirectPath)
				return handlers.delegatedCallback(event);
		}
	}
	if (method === 'POST') {
		if (path === config.loginPath) return handlers.login(event);
		if (path === config.logoutPath) return handlers.logout(event);
		if (path === config.permissionsPath) return handlers.permissions(event);
	}
	return undefined;
}
