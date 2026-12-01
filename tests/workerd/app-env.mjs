// Stand-ins for SvelteKit's virtual modules inside the bundled test Worker.
export const dev = true; // loopback OAuth client: no origin or assertion key needed
export const building = false;
export function getRequestEvent() {
	throw new Error('No SvelteKit request in this Worker');
}
