import type { DiskUsage } from '#lib/api';

export function formatPct(val: number | null | undefined): string {
	return typeof val === 'number' && Number.isFinite(val) ? `${val.toFixed(1)}%` : '—';
}

export function formatRam(used: number | null | undefined, total: number | null | undefined): string {
	if (
		typeof used !== 'number' ||
		!Number.isFinite(used) ||
		typeof total !== 'number' ||
		!Number.isFinite(total) ||
		total <= 0
	) {
		return '—';
	}
	return `${Math.round(used)} / ${Math.round(total)} MB`;
}

export function selectPrimaryDisk(disks: DiskUsage[] | null | undefined): {
	mount: string;
	used_gb: number;
	total_gb: number;
	pct: number;
} | null {
	if (!Array.isArray(disks) || disks.length === 0) return null;
	const valid = disks.filter(
		(d) =>
			typeof d?.mount === 'string' &&
			d.mount.trim().length > 0 &&
			typeof d.used_gb === 'number' &&
			Number.isFinite(d.used_gb) &&
			d.used_gb >= 0 &&
			typeof d.total_gb === 'number' &&
			Number.isFinite(d.total_gb) &&
			d.total_gb > 0
	);
	if (valid.length === 0) return null;
	const target =
		valid.find((d) => d.mount === '/') ??
		valid.reduce((best, cur) =>
			cur.used_gb / cur.total_gb > best.used_gb / best.total_gb ? cur : best
		);
	return {
		mount: target.mount,
		used_gb: target.used_gb,
		total_gb: target.total_gb,
		pct: (target.used_gb / target.total_gb) * 100
	};
}

export function formatDisk(disks: DiskUsage[] | null | undefined): string {
	const d = selectPrimaryDisk(disks);
	return d ? `${d.pct.toFixed(1)}%` : '—';
}

export function formatBps(bps: number | null | undefined): string {
	if (typeof bps !== 'number' || !Number.isFinite(bps) || bps < 0) return '—';
	if (bps >= 1024 * 1024) return `${(bps / (1024 * 1024)).toFixed(2)} MB/s`;
	if (bps >= 1024) return `${(bps / 1024).toFixed(1)} KB/s`;
	return `${Math.round(bps)} B/s`;
}

export function formatUptime(sec: number | null | undefined): string {
	if (typeof sec !== 'number' || !Number.isFinite(sec) || sec < 0) return '—';
	const days = Math.floor(sec / 86_400);
	const hours = Math.floor((sec % 86_400) / 3600);
	const mins = Math.floor((sec % 3600) / 60);
	if (days > 0) return `${days}h ${hours}j ${mins}m`;
	if (hours > 0) return `${hours}j ${mins}m`;
	return `${mins}m`;
}

export function formatSeen(raw: string | null | undefined): string {
	if (!raw) return 'Belum pernah terhubung';
	const d = new Date(raw);
	return Number.isNaN(d.getTime()) ? raw : d.toLocaleString('id-ID');
}

export function formatUnixTime(ts: number): string {
	return new Date(ts * 1000).toLocaleTimeString('id-ID', {
		hour: '2-digit',
		minute: '2-digit'
	});
}

export function formatUnixDateTime(ts: number | null | undefined): string {
	if (typeof ts !== 'number' || !Number.isFinite(ts) || ts <= 0) return '—';
	return new Date(ts * 1000).toLocaleString('id-ID');
}

export function nodeStatusMeta(
	status: string,
	revokedAt?: number | null
): { label: string; cls: string } {
	if (revokedAt || status === 'revoked') {
		return { label: 'revoked', cls: 'status-danger' };
	}
	if (status === 'online') {
		return { label: 'online', cls: 'status-ok' };
	}
	if (status === 'unconfirmed') {
		return { label: 'unconfirmed', cls: 'status-warn' };
	}
	return { label: status || 'pending', cls: 'status-warn' };
}
