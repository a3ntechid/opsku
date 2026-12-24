<script lang="ts">
	import { AlertTriangle, Cpu, MemoryStick, Network, HardDrive, RefreshCw } from '@lucide/svelte';
	import { api, ApiError, type NodeMetricPoint, type NodeMetricsResponse } from '#lib/api';
	import { formatBps, formatPct, formatSeen, formatUnixTime } from '#lib/format';
	import ChoiceCards from '#lib/components/ChoiceCards.svelte';

	let {
		nodeId,
		refreshTick = 0
	}: {
		nodeId: string;
		refreshTick?: number;
	} = $props();

	let windowRange = $state<'1h' | '6h' | '24h'>('1h');
	let metrics = $state<NodeMetricsResponse | null>(null);
	let loading = $state(true);
	let err = $state('');
	let inflight = false;

	const WINDOW_OPTIONS = [
		{ value: '1h', label: '1 Jam' },
		{ value: '6h', label: '6 Jam' },
		{ value: '24h', label: '24 Jam' }
	];

	const CHART_W = 640;
	const CHART_H = 156;
	const PAD_X = 12;
	const PAD_Y = 14;

	async function loadMetrics() {
		if (!nodeId || inflight) return;
		inflight = true;
		err = '';
		try {
			metrics = await api<NodeMetricsResponse>(
				`/nodes/${encodeURIComponent(nodeId)}/metrics?window=${encodeURIComponent(windowRange)}`
			);
		} catch (e) {
			err = e instanceof ApiError ? e.message : 'Gagal memuat riwayat metrik.';
		} finally {
			loading = false;
			inflight = false;
		}
	}

	$effect(() => {
		const _id = nodeId;
		const _w = windowRange;
		const _t = refreshTick;
		void _id;
		void _w;
		void _t;
		void loadMetrics();
	});

	function buildPolyline(
		points: NodeMetricPoint[],
		getVal: (p: NodeMetricPoint) => number | null,
		maxVal: number
	): { line: string; area: string; validCount: number } {
		if (points.length === 0 || maxVal <= 0) {
			return { line: '', area: '', validCount: 0 };
		}
		const usableW = CHART_W - PAD_X * 2;
		const usableH = CHART_H - PAD_Y * 2;
		const minT = points[0].recorded_at;
		const spanT = Math.max(1, points[points.length - 1].recorded_at - minT);

		const coords: Array<{ x: number; y: number }> = [];
		for (let i = 0; i < points.length; i++) {
			const v = getVal(points[i]);
			if (typeof v !== 'number' || !Number.isFinite(v)) continue;
			const ratioX = points.length === 1 ? 0.5 : (points[i].recorded_at - minT) / spanT;
			const x = PAD_X + ratioX * usableW;
			const clamped = Math.max(0, Math.min(1, v / maxVal));
			const y = PAD_Y + (1 - clamped) * usableH;
			coords.push({ x, y });
		}
		if (coords.length === 0) {
			return { line: '', area: '', validCount: 0 };
		}
		if (coords.length === 1) {
			const c = coords[0];
			const line = `${PAD_X.toFixed(1)},${c.y.toFixed(1)} ${(CHART_W - PAD_X).toFixed(1)},${c.y.toFixed(1)}`;
			const base = (CHART_H - PAD_Y).toFixed(1);
			const area = `${PAD_X.toFixed(1)},${base} ${line} ${(CHART_W - PAD_X).toFixed(1)},${base}`;
			return { line, area, validCount: 1 };
		}
		const line = coords.map((c) => `${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(' ');
		const base = (CHART_H - PAD_Y).toFixed(1);
		const area = `${coords[0].x.toFixed(1)},${base} ${line} ${coords[coords.length - 1].x.toFixed(1)},${base}`;
		return { line, area, validCount: coords.length };
	}

	let points = $derived(metrics?.points ?? []);
	let latest = $derived(points.length > 0 ? points[points.length - 1] : null);
	let cpuShape = $derived(buildPolyline(points, (p) => p.cpu_pct, 100));

	let memTotalMax = $derived(
		points.reduce((m, p) => Math.max(m, p.mem_total_mb || 0), 1)
	);
	let memShape = $derived(buildPolyline(points, (p) => p.mem_used_mb, memTotalMax));

	let hasNetTelemetry = $derived(
		points.some(
			(p) =>
				(typeof p.net_rx_bps === 'number' && Number.isFinite(p.net_rx_bps)) ||
				(typeof p.net_tx_bps === 'number' && Number.isFinite(p.net_tx_bps))
		)
	);
	let netMax = $derived(
		Math.max(
			1024,
			...points.map((p) => Math.max(p.net_rx_bps ?? 0, p.net_tx_bps ?? 0))
		)
	);
	let netRxShape = $derived(buildPolyline(points, (p) => p.net_rx_bps, netMax));
	let netTxShape = $derived(buildPolyline(points, (p) => p.net_tx_bps, netMax));
</script>

<div class="space-y-4">
	<div class="flex flex-wrap items-center justify-between gap-3">
		<div class="w-full sm:w-auto sm:min-w-[260px]">
			<ChoiceCards
				label="Rentang waktu metrik"
				options={WINDOW_OPTIONS}
				bind:value={windowRange}
				columns="grid-cols-3"
			/>
		</div>
		<button type="button" class="clay-button-secondary" onclick={loadMetrics} disabled={loading}>
			<RefreshCw size={16} class={loading ? 'animate-spin' : ''} />
			<span>Muat Metrik</span>
		</button>
	</div>

	{#if metrics?.metrics_stale}
		<div class="status-warn flex flex-wrap items-center gap-2 rounded-2xl px-4 py-3 text-sm" role="status">
			<AlertTriangle size={18} />
			<span>
				Telemetri kedaluwarsa (stale). Sampel terakhir:
				<span class="font-mono font-semibold">{formatSeen(metrics.last_seen_at)}</span>.
			</span>
		</div>
	{:else if metrics && metrics.interval_secs === null && metrics.last_seen_at}
		<div class="clay-card-elevated px-4 py-2.5 text-xs text-muted-foreground">
			Agen lama tanpa pengumuman interval sampling · mengandalkan koneksi aktif · terakhir terlihat
			<span class="font-mono text-foreground">{formatSeen(metrics.last_seen_at)}</span>.
		</div>
	{/if}

	{#if err}
		<div class="status-danger rounded-2xl px-4 py-3 text-sm" role="alert">{err}</div>
	{:else if loading && !metrics}
		<div class="clay-card p-6 text-sm text-muted-foreground">Memuat grafik telemetri...</div>
	{:else if points.length === 0}
		<div class="clay-card-elevated p-6 text-center text-sm text-muted-foreground">
			Belum ada sampel metrik pada rentang {windowRange}. Grafik akan terisi otomatis saat agen mengirim <code>metrics.tick</code>.
		</div>
	{:else}
		<div class="grid gap-4 lg:grid-cols-2">
			<!-- CPU Chart -->
			<article class="clay-card space-y-3 p-4 sm:p-5">
				<div class="flex items-center justify-between gap-2">
					<h3 class="flex items-center gap-2 text-sm font-bold text-foreground">
						<Cpu size={16} class="text-primary" />
						<span>Penggunaan CPU</span>
					</h3>
					<span class="font-mono text-sm font-bold tabular-nums text-foreground">
						{formatPct(latest?.cpu_pct)}
					</span>
				</div>
				<svg
					viewBox="0 0 {CHART_W} {CHART_H}"
					class="h-36 w-full overflow-visible rounded-xl bg-elevated"
					role="img"
					aria-label="Grafik penggunaan CPU"
				>
					<line x1={PAD_X} y1={PAD_Y} x2={CHART_W - PAD_X} y2={PAD_Y} stroke="currentColor" stroke-opacity="0.1" stroke-dasharray="4 4" />
					<line x1={PAD_X} y1={CHART_H / 2} x2={CHART_W - PAD_X} y2={CHART_H / 2} stroke="currentColor" stroke-opacity="0.1" stroke-dasharray="4 4" />
					<line x1={PAD_X} y1={CHART_H - PAD_Y} x2={CHART_W - PAD_X} y2={CHART_H - PAD_Y} stroke="currentColor" stroke-opacity="0.15" />
					{#if cpuShape.area}
						<polygon points={cpuShape.area} fill="var(--primary)" fill-opacity="0.14" />
					{/if}
					{#if cpuShape.line}
						<polyline points={cpuShape.line} fill="none" stroke="var(--primary)" stroke-width="2.5" stroke-linejoin="round" stroke-linecap="round" />
					{/if}
				</svg>
				<div class="flex justify-between font-mono text-xs tabular-nums text-muted-foreground">
					<span>{formatUnixTime(points[0].recorded_at)}</span>
					<span>{points.length} sampel</span>
					<span>{formatUnixTime(points[points.length - 1].recorded_at)}</span>
				</div>
			</article>

			<!-- RAM Chart -->
			<article class="clay-card space-y-3 p-4 sm:p-5">
				<div class="flex items-center justify-between gap-2">
					<h3 class="flex items-center gap-2 text-sm font-bold text-foreground">
						<MemoryStick size={16} class="text-primary" />
						<span>Memori (RAM)</span>
					</h3>
					<span class="font-mono text-sm font-bold tabular-nums text-foreground">
						{latest ? `${latest.mem_used_mb} / ${latest.mem_total_mb} MB` : '—'}
					</span>
				</div>
				<svg
					viewBox="0 0 {CHART_W} {CHART_H}"
					class="h-36 w-full overflow-visible rounded-xl bg-elevated"
					role="img"
					aria-label="Grafik penggunaan memori"
				>
					<line x1={PAD_X} y1={PAD_Y} x2={CHART_W - PAD_X} y2={PAD_Y} stroke="currentColor" stroke-opacity="0.1" stroke-dasharray="4 4" />
					<line x1={PAD_X} y1={CHART_H / 2} x2={CHART_W - PAD_X} y2={CHART_H / 2} stroke="currentColor" stroke-opacity="0.1" stroke-dasharray="4 4" />
					<line x1={PAD_X} y1={CHART_H - PAD_Y} x2={CHART_W - PAD_X} y2={CHART_H - PAD_Y} stroke="currentColor" stroke-opacity="0.15" />
					{#if memShape.area}
						<polygon points={memShape.area} fill="var(--primary)" fill-opacity="0.14" />
					{/if}
					{#if memShape.line}
						<polyline points={memShape.line} fill="none" stroke="var(--primary)" stroke-width="2.5" stroke-linejoin="round" stroke-linecap="round" />
					{/if}
				</svg>
				<div class="flex justify-between font-mono text-xs tabular-nums text-muted-foreground">
					<span>{formatUnixTime(points[0].recorded_at)}</span>
					<span>Kapasitas {memTotalMax} MB</span>
					<span>{formatUnixTime(points[points.length - 1].recorded_at)}</span>
				</div>
			</article>

			<!-- Network RX/TX -->
			<article class="clay-card space-y-3 p-4 sm:p-5 lg:col-span-2">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<h3 class="flex items-center gap-2 text-sm font-bold text-foreground">
						<Network size={16} class="text-primary" />
						<span>Lalu Lintas Jaringan</span>
					</h3>
					<div class="flex flex-wrap items-center gap-4 font-mono text-xs tabular-nums">
						<span class="text-primary">RX: {formatBps(latest?.net_rx_bps)}</span>
						<span class="text-foreground">TX: {formatBps(latest?.net_tx_bps)}</span>
					</div>
				</div>

				{#if !hasNetTelemetry}
					<div class="clay-card-elevated p-4 text-xs text-muted-foreground">
						Telemetri laju jaringan belum tersedia (agen versi lama atau belum ada dua sampel berurutan).
					</div>
				{:else}
					<svg
						viewBox="0 0 {CHART_W} {CHART_H}"
						class="h-36 w-full overflow-visible rounded-xl bg-elevated"
						role="img"
						aria-label="Grafik lalu lintas jaringan RX dan TX"
					>
						<line x1={PAD_X} y1={PAD_Y} x2={CHART_W - PAD_X} y2={PAD_Y} stroke="currentColor" stroke-opacity="0.1" stroke-dasharray="4 4" />
						<line x1={PAD_X} y1={CHART_H / 2} x2={CHART_W - PAD_X} y2={CHART_H / 2} stroke="currentColor" stroke-opacity="0.1" stroke-dasharray="4 4" />
						<line x1={PAD_X} y1={CHART_H - PAD_Y} x2={CHART_W - PAD_X} y2={CHART_H - PAD_Y} stroke="currentColor" stroke-opacity="0.15" />
						{#if netRxShape.line}
							<polyline points={netRxShape.line} fill="none" stroke="var(--primary)" stroke-width="2.5" stroke-linejoin="round" stroke-linecap="round" />
						{/if}
						{#if netTxShape.line}
							<polyline points={netTxShape.line} fill="none" stroke="var(--ok)" stroke-width="2" stroke-dasharray="6 3" stroke-linejoin="round" stroke-linecap="round" />
						{/if}
					</svg>
				{/if}

				<div class="flex flex-wrap items-center justify-between gap-2 border-t border-border pt-2 text-xs text-muted-foreground">
					<span class="flex items-center gap-1.5">
						<HardDrive size={14} />
						<span>
							Disk utama ({metrics?.disk_mount ?? latest?.disk_mount ?? '—'}):
							{#if latest?.disk_used_gb != null && latest?.disk_total_gb != null}
								<span class="font-mono tabular-nums text-foreground">
									{latest.disk_used_gb.toFixed(1)} / {latest.disk_total_gb.toFixed(1)} GB
								</span>
							{:else}
								<span>—</span>
							{/if}
						</span>
					</span>
					{#if hasNetTelemetry}
						<span class="font-mono tabular-nums">Puncak skala: {formatBps(netMax)}</span>
					{/if}
				</div>
			</article>
		</div>
	{/if}
</div>
