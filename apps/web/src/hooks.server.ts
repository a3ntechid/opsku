import type { Handle } from '@sveltejs/kit/hooks';
import { safeNext } from '#lib/redirect';

const BASE = '/opsku';
const PUBLIC_EXACT = new Set([
	`${BASE}/login`,
	`${BASE}/offline`,
	`${BASE}/manifest.webmanifest`,
	`${BASE}/service-worker.js`,
	`${BASE}/icon-192.png`,
	`${BASE}/icon-512.png`,
	`${BASE}/favicon.svg`,
	`${BASE}/favicon.png`
]);
const PUBLIC_PREFIXES = [`${BASE}/_app/`, `${BASE}/icons/`];

function isPublicPath(pathname: string): boolean {
	return (
		PUBLIC_EXACT.has(pathname) ||
		PUBLIC_PREFIXES.some((prefix) => pathname.startsWith(prefix))
	);
}

function applySecurityHeaders(headers: Headers, pathname: string): void {
	headers.set('X-Content-Type-Options', 'nosniff');
	headers.set('X-Frame-Options', 'DENY');
	headers.set('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
	if (!headers.has('Content-Security-Policy')) {
		headers.set(
			'Content-Security-Policy',
			"frame-ancestors 'none'; base-uri 'self'; object-src 'none'; form-action 'self' https://a3ntech.id"
		);
	}
	headers.set(
		'Referrer-Policy',
		pathname === `${BASE}/login` ? 'no-referrer' : 'strict-origin-when-cross-origin'
	);
	if (!pathname.startsWith(`${BASE}/_app/immutable/`)) {
		headers.set('Cache-Control', 'private, no-store');
	}
}

function redirectWithHeaders(location: string, pathname: string): Response {
	const headers = new Headers({ Location: location });
	applySecurityHeaders(headers, pathname);
	return new Response(null, { status: 302, headers });
}

function failClosed503(pathname: string): Response {
	const headers = new Headers({ 'Content-Type': 'text/plain; charset=utf-8' });
	applySecurityHeaders(headers, pathname);
	return new Response('Layanan autentikasi tidak tersedia.', { status: 503, headers });
}

type SessionResult =
	| { status: 'ok'; data: { user: App.OpsKuUser; csrf: string; reauthenticated_at: number | null; totp_enabled: boolean; sso_linked: boolean } }
	| { status: 'unauthorized' }
	| { status: 'unavailable' };

async function verifySession(sessionCookieValue: string | undefined): Promise<SessionResult> {
	if (!sessionCookieValue) return { status: 'unauthorized' };
	const internalBase = (process.env.INTERNAL_API_URL || 'http://127.0.0.1:8090').replace(/\/+$/, '');
	try {
		const res = await fetch(`${internalBase}/opsku/api/v1/auth/me`, {
			method: 'GET',
			redirect: 'manual',
			signal: AbortSignal.timeout(5000),
			headers: {
				Cookie: `opsku_session=${sessionCookieValue}`,
				Accept: 'application/json'
			}
		});
		if (res.status === 200) {
			const data = await res.json();
			if (!data?.user?.id || typeof data?.csrf !== 'string') {
				return { status: 'unavailable' };
			}
			return { status: 'ok', data };
		}
		if (res.status === 401 || res.status === 403) {
			return { status: 'unauthorized' };
		}
		return { status: 'unavailable' };
	} catch {
		return { status: 'unavailable' };
	}
}

export const handle: Handle = async ({ event, resolve }) => {
	const { pathname, search, origin } = event.url;

	// Core owns /opsku/api/* — never proxy API calls from hooks.server.ts.
	if (pathname === `${BASE}/api` || pathname.startsWith(`${BASE}/api/`)) {
		const headers = new Headers({ 'Content-Type': 'application/json' });
		applySecurityHeaders(headers, pathname);
		return new Response(JSON.stringify({ error: 'not found' }), { status: 404, headers });
	}

	const sessionCookie = event.cookies.get('opsku_session');

	event.locals.user = null;
	event.locals.csrf = null;
	event.locals.reauthenticatedAt = null;
	event.locals.totpEnabled = false;
	event.locals.ssoLinked = false;
	event.locals.isPublic = isPublicPath(pathname);

	if (pathname === BASE || pathname === `${BASE}/`) {
		const verified = await verifySession(sessionCookie);
		if (verified.status === 'unavailable') return failClosed503(pathname);
		return redirectWithHeaders(
			verified.status === 'ok' ? `${BASE}/dashboard` : `${BASE}/login`,
			pathname
		);
	}

	if (isPublicPath(pathname)) {
		const response = await resolve(event);
		applySecurityHeaders(response.headers, pathname);
		return response;
	}

	const verified = await verifySession(sessionCookie);
	if (verified.status === 'unavailable') {
		return failClosed503(pathname);
	}
	if (verified.status !== 'ok') {
		const targetNext = safeNext(`${pathname}${search}`, origin);
		return redirectWithHeaders(
			`${BASE}/login?next=${encodeURIComponent(targetNext)}`,
			pathname
		);
	}

	event.locals.user = verified.data.user;
	event.locals.csrf = verified.data.csrf;
	event.locals.reauthenticatedAt = verified.data.reauthenticated_at ?? null;
	event.locals.totpEnabled = Boolean(verified.data.totp_enabled);
	event.locals.ssoLinked = Boolean(verified.data.sso_linked);

	const response = await resolve(event);
	applySecurityHeaders(response.headers, pathname);
	return response;
};
