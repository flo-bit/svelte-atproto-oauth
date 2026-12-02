import type { Cookies } from '@sveltejs/kit';
import { cookieOptions } from './cookies.js';

export const FLOW_TTL_SECONDS = 600;
const MAX_FLOW_COOKIES = 5;

function flowCookiePrefix(dev: boolean): string {
	return `${dev ? '' : '__Host-'}atproto_oauth_`;
}

export function flowCookieName(stateId: string, dev: boolean): string | null {
	// Do not use unchecked callback input as a cookie name.
	if (!/^[A-Za-z0-9_-]{1,128}$/.test(stateId)) return null;
	return `${flowCookiePrefix(dev)}${stateId}`;
}

export async function bindingHash(value: string): Promise<string> {
	const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
	return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

export function createBrowserBinding(): string {
	return Array.from(crypto.getRandomValues(new Uint8Array(32)), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

/** Per-flow cookies let independent tabs finish in either order. Only the hash
 * enters server-side OAuth state; the browser secret never enters a URL.
 * Prunes the oldest flow cookies past the cap so abandoned starts do not grow headers.
 */
export function setFlowCookie(cookies: Cookies, stateId: string, binding: string, dev: boolean): void {
	const name = flowCookieName(stateId, dev);
	if (!name) throw new Error('Invalid OAuth state ID');
	const prefix = flowCookiePrefix(dev);
	const existing = cookies
		.getAll()
		.map((cookie) => cookie.name)
		.filter((cookieName) => cookieName.startsWith(prefix) && cookieName !== name);
	const excess = existing.length - (MAX_FLOW_COOKIES - 1);
	for (let i = 0; i < excess; i++) {
		cookies.delete(existing[i], { path: '/' });
	}
	cookies.set(name, binding, cookieOptions(FLOW_TTL_SECONDS, dev));
}

export async function matchesFlowCookie(cookies: Cookies, stateId: string, hash: string | undefined, dev: boolean): Promise<boolean> {
	const name = flowCookieName(stateId, dev);
	const value = name ? cookies.get(name) : undefined;
	if (!value || !/^[a-f0-9]{64}$/.test(value) || !hash) return false;
	return await bindingHash(value) === hash;
}
