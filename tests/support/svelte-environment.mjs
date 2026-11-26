export let dev = true;
export let building = false;

export function setSvelteEnv(next) {
	if ('dev' in next) dev = next.dev;
	if ('building' in next) building = next.building;
}
