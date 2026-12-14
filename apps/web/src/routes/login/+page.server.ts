import { env } from '$env/dynamic/private';
import type { PageServerLoad } from './$types';
import { safeNext } from '$lib/redirect';

export const load: PageServerLoad = async ({ url }) => {
	const internalBase = (env.INTERNAL_API_URL || 'http://127.0.0.1:8090').replace(/\/+$/, '');
	let initialized = true;
	let ssoEnabled = false;
	let statusUnavailable = false;

	try {
		const res = await fetch(`${internalBase}/opsku/api/v1/auth/status`, {
			method: 'GET',
			redirect: 'manual',
			signal: AbortSignal.timeout(5000),
			headers: { Accept: 'application/json' }
		});
		if (res.ok) {
			const body = await res.json();
			initialized = Boolean(body?.initialized);
			ssoEnabled = Boolean(body?.sso_enabled);
		} else {
			statusUnavailable = true;
		}
	} catch {
		statusUnavailable = true;
	}

	return {
		initialized,
		ssoEnabled,
		statusUnavailable,
		next: safeNext(url.searchParams.get('next'), url.origin),
		step: url.searchParams.get('step') === 'totp' ? 'totp' : 'credentials'
	};
};
