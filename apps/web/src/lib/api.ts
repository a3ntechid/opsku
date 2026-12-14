const API_BASE = '/opsku/api/v1';

let csrfToken: string | null = null;

export function setCsrfToken(token: string | null): void {
	csrfToken = token;
}

export function getCsrfToken(): string | null {
	return csrfToken;
}

export class ApiError extends Error {
	status: number;
	retryAfter: number | null;

	constructor(status: number, message: string, retryAfter: number | null = null) {
		super(message);
		this.name = 'ApiError';
		this.status = status;
		this.retryAfter = retryAfter;
	}
}

function buildUrl(path: string): string {
	if (path.startsWith('/opsku/api/v1')) return path;
	const clean = path.startsWith('/') ? path : `/${path}`;
	return `${API_BASE}${clean}`;
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
	const method = (init.method ?? 'GET').toUpperCase();
	const headers = new Headers(init.headers);
	if (!headers.has('Accept')) {
		headers.set('Accept', 'application/json');
	}
	if (init.body !== undefined && !headers.has('Content-Type')) {
		headers.set('Content-Type', 'application/json');
	}
	if (method !== 'GET' && method !== 'HEAD' && csrfToken) {
		headers.set('X-Opsku-Csrf', csrfToken);
	}

	const res = await fetch(buildUrl(path), {
		...init,
		method,
		headers,
		credentials: 'same-origin'
	});

	if (res.status === 204) {
		return undefined as T;
	}

	let payload: unknown = null;
	const ct = res.headers.get('content-type') ?? '';
	if (ct.includes('application/json')) {
		payload = await res.json().catch(() => null);
	}

	if (!res.ok) {
		const retryRaw = res.headers.get('retry-after');
		const retryAfter = retryRaw ? Number.parseInt(retryRaw, 10) : null;
		let message = `Permintaan gagal (${res.status})`;
		if (payload && typeof payload === 'object' && 'error' in payload) {
			const errField = (payload as { error: unknown }).error;
			if (typeof errField === 'string' && errField.trim()) {
				message = errField;
			} else if (
				errField &&
				typeof errField === 'object' &&
				'message' in errField &&
				typeof (errField as { message: unknown }).message === 'string'
			) {
				message = (errField as { message: string }).message;
			}
		}
		throw new ApiError(res.status, message, Number.isFinite(retryAfter) ? retryAfter : null);
	}

	return payload as T;
}

export interface DiskUsage {
	mount: string;
	used_gb: number;
	total_gb: number;
}

export interface NodeSummary {
	id: string;
	name: string;
	env: string;
	capabilities: string[];
	detected_modules: string[];
	agent_version: string | null;
	status: string;
	last_seen_at: string | null;
	last_metrics: {
		cpu_pct?: number | null;
		load_avg?: [number, number, number] | null;
		mem_used_mb?: number | null;
		mem_total_mb?: number | null;
		disks?: DiskUsage[] | null;
		uptime_sec?: number | null;
	} | null;
}

export interface AuthMeResponse {
	user: App.OpsKuUser;
	csrf: string;
	reauthenticated_at: number | null;
	totp_enabled: boolean;
	sso_linked: boolean;
}

export interface AuthStatusResponse {
	initialized: boolean;
	sso_enabled: boolean;
}

export interface ApiKeySummary {
	id: string;
	name: string;
	prefix: string;
	scopes: string[];
	max_role: string;
	created_at: number;
	expires_at: number;
	last_used_at: number | null;
	revoked_at: number | null;
}

export interface UserSummary {
	id: string;
	name: string;
	email: string;
	email_verified: boolean;
	role: 'viewer' | 'operator' | 'admin' | string;
	active: boolean;
	allow_shell: boolean;
	sso_linked: boolean;
	totp_enabled: boolean;
	created_at: number;
}
