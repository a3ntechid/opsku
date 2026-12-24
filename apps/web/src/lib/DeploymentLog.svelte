<script lang="ts">
	import { onDestroy } from 'svelte';
	import { X, RefreshCw, Terminal, AlertTriangle, CheckCircle2, XCircle, Wifi } from '@lucide/svelte';
	import {
		api,
		ApiError,
		type DeploymentDetailResponse,
		type DeploymentEventEntry
	} from '#lib/api';
	import { formatUnixDateTime } from '#lib/format';

	let {
		open = $bindable(false),
		deploymentId = null,
		onTerminal
	}: {
		open: boolean;
		deploymentId: string | null;
		onTerminal?: (status: string) => void | Promise<void>;
	} = $props();

	let detail = $state<DeploymentDetailResponse | null>(null);
	let events = $state<DeploymentEventEntry[]>([]);
	let loading = $state(false);
	let err = $state('');
	let wsConnected = $state(false);
	let hasGaps = $state(false);
	let truncated = $state(false);
	let lastSeq = 0;

	let ws: WebSocket | null = null;
	let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
	let closedManually = false;

	function portal(node: HTMLElement) {
		document.body.appendChild(node);
		return {
			destroy() {
				node.remove();
			}
		};
	}

	function closeSocket() {
		if (reconnectTimer) {
			clearTimeout(reconnectTimer);
			reconnectTimer = null;
		}
		if (ws) {
			ws.onopen = null;
			ws.onmessage = null;
			ws.onerror = null;
			ws.onclose = null;
			ws.close();
			ws = null;
		}
		wsConnected = false;
	}

	function closeDrawer() {
		closedManually = true;
		closeSocket();
		open = false;
	}

	function statusBadgeCls(st: string): string {
		if (st === 'succeeded') return 'status-ok';
		if (st === 'failed') return 'status-danger';
		return 'status-warn';
	}

	function mergeEvents(incoming: DeploymentEventEntry[]) {
		const map = new Map<number, DeploymentEventEntry>();
		for (const ev of events) {
			map.set(ev.seq, ev);
		}
		for (const ev of incoming) {
			map.set(ev.seq, ev);
			if (ev.seq > lastSeq) lastSeq = ev.seq;
		}
		events = Array.from(map.values()).sort((a, b) => a.seq - b.seq);
	}

	function isTerminalStatus(st: string | undefined): boolean {
		return st === 'succeeded' || st === 'failed' || st === 'rolled_back' || st === 'cancelled';
	}

	function connectWs(depId: string) {
		if (closedManually || !open) return;
		closeSocket();
		const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
		const url = `${proto}//${window.location.host}/opsku/api/v1/deployments/${encodeURIComponent(depId)}/logs/ws?after=${lastSeq}`;
		const sock = new WebSocket(url);
		ws = sock;

		sock.onopen = () => {
			wsConnected = true;
		};

		sock.onmessage = (msg) => {
			try {
				const frame = JSON.parse(String(msg.data));
				if (frame.type === 'snapshot' || frame.type === 'catchup') {
					if (frame.has_gaps) hasGaps = true;
					if (frame.truncated) truncated = true;
					if (Array.isArray(frame.events)) {
						mergeEvents(frame.events);
					}
					if (detail && frame.status) {
						detail = {
							...detail,
							status: frame.status,
							step: frame.step ?? detail.step
						};
					}
					if (frame.terminal) {
						void refreshDetail(depId);
						void onTerminal?.(frame.status);
					}
				} else if (frame.type === 'event') {
					mergeEvents([
						{
							seq: Number(frame.seq),
							step: frame.step ?? null,
							kind: frame.terminal ? 'result' : 'progress',
							summary: String(frame.summary ?? ''),
							created_at: Math.floor(Date.now() / 1000)
						}
					]);
					if (detail) {
						detail = {
							...detail,
							status: frame.status ?? detail.status,
							step: frame.step ?? detail.step
						};
					}
					if (frame.terminal) {
						void refreshDetail(depId);
						void onTerminal?.(String(frame.status ?? ''));
					}
				}
			} catch {
				// ignore malformed frame
			}
		};

		sock.onclose = () => {
			wsConnected = false;
			if (!closedManually && open && detail && !isTerminalStatus(detail.status)) {
				reconnectTimer = setTimeout(() => connectWs(depId), 1500);
			}
		};
	}

	async function refreshDetail(depId: string) {
		loading = !detail;
		err = '';
		try {
			const res = await api<DeploymentDetailResponse>(
				`/deployments/${encodeURIComponent(depId)}`
			);
			detail = res;
			hasGaps = Boolean(res.has_gaps);
			truncated = res.truncated_before_seq !== null;
			if (Array.isArray(res.events)) {
				mergeEvents(res.events);
			}
		} catch (e) {
			err = e instanceof ApiError ? e.message : 'Gagal memuat detail deployment.';
		} finally {
			loading = false;
		}
	}

	$effect(() => {
		if (open && deploymentId) {
			closedManually = false;
			detail = null;
			events = [];
			hasGaps = false;
			truncated = false;
			lastSeq = 0;
			const targetId = deploymentId;
			void refreshDetail(targetId).then(() => {
				if (!closedManually && open) {
					connectWs(targetId);
				}
			});
		} else {
			closeSocket();
		}
	});

	onDestroy(() => {
		closedManually = true;
		closeSocket();
	});
</script>

{#if open && deploymentId}
	<div
		use:portal
		class="fixed inset-0 z-50 flex justify-end bg-black/50 backdrop-blur-sm"
		role="dialog"
		aria-modal="true"
		aria-labelledby="dep-log-title"
	>
		<div class="clay-card flex h-full w-full max-w-2xl flex-col rounded-none sm:rounded-l-[26px] p-5 sm:p-6">
			<div class="flex flex-wrap items-center justify-between gap-3 border-b border-border/60 pb-4">
				<div class="min-w-0 space-y-1">
					<div class="flex items-center gap-2">
						<Terminal size={18} class="text-primary" />
						<h2 id="dep-log-title" class="font-display text-lg font-bold text-foreground">
							Log Deployment
						</h2>
					</div>
					<div class="font-mono text-xs text-muted-foreground">
						{deploymentId}
						{#if detail}
							· r{detail.revision_no} · {detail.trigger_type}
						{/if}
					</div>
				</div>

				<div class="flex items-center gap-2">
					{#if detail}
						<span class="rounded-full px-2.5 py-1 text-xs font-semibold uppercase {statusBadgeCls(detail.status)}">
							{detail.status}
						</span>
					{/if}
					<button
						type="button"
						class="clay-button-secondary p-2"
						onclick={() => deploymentId && refreshDetail(deploymentId)}
						aria-label="Muat ulang log"
					>
						<RefreshCw size={15} />
					</button>
					<button
						type="button"
						class="clay-button-secondary p-2"
						onclick={closeDrawer}
						aria-label="Tutup log drawer"
					>
						<X size={16} />
					</button>
				</div>
			</div>

			<div class="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
				<div class="flex items-center gap-2">
					<Wifi size={14} class={wsConnected ? 'text-emerald-600' : 'text-muted-foreground'} />
					<span>{wsConnected ? 'Stream live tersambung' : 'Stream idle / selesai'}</span>
					{#if detail?.step}
						<span>· tahap: <code class="font-semibold text-foreground">{detail.step}</code></span>
					{/if}
				</div>
				{#if detail}
					<span>{detail.actor} · {formatUnixDateTime(detail.created_at)}</span>
				{/if}
			</div>

			{#if err}
				<div class="status-danger mt-3 flex items-center gap-2 rounded-2xl px-3.5 py-2.5 text-xs">
					<XCircle size={15} />
					<span>{err}</span>
				</div>
			{/if}

			{#if hasGaps || truncated}
				<div class="status-warn mt-3 flex items-center gap-2 rounded-2xl px-3.5 py-2 text-xs">
					<AlertTriangle size={15} />
					<span>
						{#if truncated}
							Sebagian event awal telah dipruning; menampilkan buffer terverifikasi terbaru.
						{:else}
							Terdeteksi selisih sequence event; hasil terminal tetap diaudit.
						{/if}
					</span>
				</div>
			{/if}

			{#if detail?.error_message}
				<div class="status-danger mt-3 rounded-2xl px-3.5 py-2.5 font-mono text-xs">
					[{detail.error_code ?? 'ERROR'}] {detail.error_message}
				</div>
			{/if}

			<div class="mt-4 flex-1 overflow-y-auto rounded-2xl border border-border/60 bg-elevated p-4 font-mono text-xs space-y-2">
				{#if loading && events.length === 0}
					<div class="text-muted-foreground">Memuat riwayat event deployment...</div>
				{:else if events.length === 0}
					<div class="text-muted-foreground">
						Menunggu event eksekusi dari agen...
					</div>
				{:else}
					{#each events as ev (ev.seq)}
						<div class="flex items-start gap-2.5 border-b border-border/30 pb-1.5 last:border-b-0">
							<span class="shrink-0 text-muted-foreground">#{ev.seq}</span>
							{#if ev.step}
								<span class="shrink-0 rounded bg-surface px-1.5 py-0.5 text-[11px] font-semibold text-foreground">
									{ev.step}
								</span>
							{/if}
							<span class="flex-1 break-words text-foreground">{ev.summary}</span>
							{#if ev.kind === 'result'}
								<CheckCircle2 size={13} class="mt-0.5 shrink-0 text-primary" />
							{/if}
						</div>
					{/each}
				{/if}
			</div>
		</div>
	</div>
{/if}
