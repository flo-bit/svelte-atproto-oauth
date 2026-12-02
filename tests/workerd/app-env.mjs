// Stand-ins for SvelteKit's virtual modules inside the bundled test Worker: a deployed app.
export const dev = false;
export const building = false;
export function getRequestEvent() {
	throw new Error('No SvelteKit request in this Worker');
}
