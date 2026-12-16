const PROTECTED_PREFIXES = [
	'/opsku/dashboard',
	'/opsku/akun',
	'/opsku/settings',
	'/opsku/lint',
	'/opsku/servers',
	'/opsku/projects',
	'/opsku/stacks',
	'/opsku/databases',
	'/opsku/domains',
	'/opsku/firewall',
	'/opsku/audit',
	'/opsku/alerts'
];

function isProtectedPath(pathname: string): boolean {
	return PROTECTED_PREFIXES.some(
		(prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`)
	);
}

export function safeNext(raw: string | null | undefined, origin: string): string {
	const fallback = '/opsku/dashboard';
	if (!raw) return fallback;
	if (raw.startsWith('//')) return fallback;
	for (let i = 0; i < raw.length; i++) {
		const code = raw.charCodeAt(i);
		if (code < 0x20 || code === 0x7f || code === 0x5c) return fallback;
	}

	const pathPart = raw.split('?', 1)[0] ?? '';
	const lowerPath = pathPart.toLowerCase();
	if (
		lowerPath.includes('%2f') ||
		lowerPath.includes('%5c') ||
		lowerPath.includes('%00') ||
		lowerPath.includes('%2e') ||
		pathPart.includes('//') ||
		pathPart.includes('..')
	) {
		return fallback;
	}

	try {
		const parsed = new URL(raw, origin);
		if (parsed.origin !== origin) return fallback;
		if (!isProtectedPath(parsed.pathname)) return fallback;
		return `${parsed.pathname}${parsed.search}`;
	} catch {
		return fallback;
	}
}
