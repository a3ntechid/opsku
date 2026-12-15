<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import {
		ArrowLeft,
		Activity,
		Box,
		Cog,
		Terminal as TerminalIcon,
		ScrollText,
		RefreshCw,
		Play,
		Square,
		RotateCw,
		ShieldAlert,
		AlertTriangle
	} from '@lucide/svelte';
	import {
		api,
		ApiError,
		findApprovedGrant,
		type ContainerSummary,
		type NodeSummary,
		type RpcResponse,
		type SysSnapshotData,
		type SystemdUnitSummary
	} from '$lib/api';
	import {
		formatBps,
		formatDisk,
		formatPct,
		formatRam,
		formatSeen,
		formatUptime,
		nodeStatusMeta
	} from '$lib/format';
	import Metrics from '$lib/Metrics.svelte';
	import Terminal from '$lib/Terminal.svelte';
	import ChoiceCards from '$lib/components/ChoiceCards.svelte';
	import ProdRequestModal from '$lib/components/ProdRequestModal.svelte';

	let { data } = $props();

	let nodeId = $derived(page.params.id ?? '');
	let userRole = $derived(data.user?.role ?? 'viewer');
	let isOperatorOrAdmin = $derived(userRole === 'operator' || userRole === 'admin');
	let isAdmin = $derived(userRole === 'admin');
	let allowShell = $derived(Boolean(data.user?.allow_shell));

	let node = $state<NodeSummary | null>(null);
	let loading = $state(true);
	let refreshing = $state(false);
	let err = $state('');
	let notFound = $state(false);
	let refreshTick = $state(0);
	let inflight = false;

	let activeTab = $state<'overview' | 'containers' | 'systemd' | 'terminal' | 'logs'>('overview');

	// Snapshot
	let snapshot = $state<SysSnapshotData | null>(null);
	let snapshotBusy = $state(false);
	let snapshotErr = $state('');

	// Containers
	let containers = $state<ContainerSummary[]>([]);
	let containersLoading = $state(false);
	let containersErr = $state('');
	let containersLoaded = $state(false);
	let rpcNotice = $state('');
	let actionBusyKey = $state('');

	// Systemd
	let units = $state<SystemdUnitSummary[]>([]);
	let unitSearch = $state('');
	let unitsLoading = $state(false);
	let unitsErr = $state('');
	let unitsLoaded = $state(false);

	// Terminal
	let terminalActive = $state(false);
	let terminalApprovalId = $state<string | null>(null);
	let terminalCheckErr = $state('');
	let terminalChecking = $state(false);

	// Live Logs
	let logSource = $state<'docker' | 'systemd'>('docker');
	let logTarget = $state('');
	let logTail = $state('100');
	let logLines = $state<string[]>([]);
	let logState = $state<'idle' | 'connecting' | 'streaming' | 'closed' | 'error'>('idle');
	let logMsg = $state('');
	let autoScroll = $state(true);
	let logBoxEl: HTMLPreElement | undefined = $state();
	let logWs: WebSocket | null = null;

	// Prod approval modal
	let prodReqOpen = $state(false);
	let prodReqMethod = $state('');
	let prodReqParams = $state<Record<string, unknown>>({});
	let prodReqLabel = $state('');

	const LOG_SOURCE_OPTIONS = [
		{ value: 'docker', label: 'Docker' },
		{ value: 'systemd', label: 'Systemd' }
	];
	const LOG_TAIL_OPTIONS = [
		{ value: '50', label: '50 baris' },
		{ value: '100', label: '100 baris' },
		{ value: '300', label: '300 baris' }
	];

	let filteredUnits = $derived.by(() => {
		const q = unitSearch.trim().toLowerCase();
		if (!q) return units;
		return units.filter((u) => u.unit.toLowerCase().includes(q));
	});

	let hasDocker = $derived(Boolean(node?.detected_modules?.includes('docker')));
	let hasSystemd = $derived(Boolean(node?.detected_modules?.includes('systemd')));
	let canDeploy = $derived(Boolean(node?.capabilities?.includes('deploy')));
	let canOps = $derived(Boolean(node?.capabilities?.includes('ops')));
	let agentShellCap = $derived(Boolean(node?.capabilities?.includes('shell')));

	async function loadNode(manual = false) {
		if (!nodeId || inflight) return;
		inflight = true;
		if (manual) refreshing = true;
		err = '';
		try {
			const res = await api<{ nodes: NodeSummary[] }>('/nodes');
			const found = (res.nodes ?? []).find((n) => n.id === nodeId) ?? null;
			node = found;
			notFound = found === null;
			if (manual) refreshTick += 1;
		} catch (e) {
			if (e instanceof ApiError && e.status === 401) {
				await goto(`/opsku/login?next=${encodeURIComponent(`/opsku/servers/${nodeId}`)}`);
				return;
			}
			err = e instanceof ApiError ? e.message : 'Gagal memuat detail server.';
		} finally {
			loading = false;
			refreshing = false;
			inflight = false;
		}
	}

	async function callRpc<T>(
		method: string,
		params: Record<string, unknown>,
		opts: { dryRun?: boolean; approvalId?: string | null } = {}
	): Promise<RpcResponse<T>> {
		return api<RpcResponse<T>>(`/nodes/${encodeURIComponent(nodeId)}/rpc`, {
			method: 'POST',
			body: JSON.stringify({
				method,
				params,
				dry_run: Boolean(opts.dryRun),
				approval_id: opts.approvalId ?? undefined
			})
		});
	}

	async function fetchSnapshot() {
		if (snapshotBusy || !nodeId) return;
		snapshotBusy = true;
		snapshotErr = '';
		try {
			const res = await callRpc<SysSnapshotData>('sys.snapshot', {});
			if (!res.ok) {
				snapshotErr = res.error?.message ?? 'Gagal mengambil snapshot host.';
			} else {
				snapshot = res.data ?? null;
			}
		} catch (e) {
			snapshotErr = e instanceof ApiError ? e.message : 'Gagal mengambil snapshot host.';
		} finally {
			snapshotBusy = false;
		}
	}

	async function loadContainers() {
		if (containersLoading || !nodeId) return;
		containersLoading = true;
		containersErr = '';
		try {
			const res = await callRpc<{ containers?: ContainerSummary[] }>('docker.ps', {});
			if (!res.ok) {
				containersErr = res.error?.message ?? 'Gagal memuat daftar kontainer.';
				containers = [];
			} else {
				containers = Array.isArray(res.data?.containers) ? res.data.containers : [];
			}
			containersLoaded = true;
		} catch (e) {
			containersErr = e instanceof ApiError ? e.message : 'Gagal memuat daftar kontainer.';
		} finally {
			containersLoading = false;
		}
	}

	async function loadUnits() {
		if (unitsLoading || !nodeId) return;
		unitsLoading = true;
		unitsErr = '';
		try {
			const res = await callRpc<{ units?: SystemdUnitSummary[] }>('svc.list', {});
			if (!res.ok) {
				unitsErr = res.error?.message ?? 'Gagal memuat daftar layanan systemd.';
				units = [];
			} else {
				units = Array.isArray(res.data?.units) ? res.data.units : [];
			}
			unitsLoaded = true;
		} catch (e) {
			unitsErr = e instanceof ApiError ? e.message : 'Gagal memuat daftar layanan systemd.';
		} finally {
			unitsLoading = false;
		}
	}

	function openProdApproval(method: string, params: Record<string, unknown>, label: string) {
		prodReqMethod = method;
		prodReqParams = params;
		prodReqLabel = label;
		prodReqOpen = true;
	}

	async function runMutatingRpc(
		method: 'docker.action' | 'svc.action',
		params: Record<string, string>,
		resourceName: string,
		actionName: string,
		dryRun = false
	) {
		if (!node) return;
		const busyKey = `${method}:${resourceName}:${actionName}`;
		actionBusyKey = busyKey;
		rpcNotice = '';
		if (method === 'docker.action') containersErr = '';
		else unitsErr = '';

		try {
			let approvalId: string | null = null;
			if (node.env === 'prod' && !dryRun) {
				approvalId = await findApprovedGrant(
					node.id,
					`${method}:${actionName}`,
					resourceName
				);
				if (!approvalId) {
					openProdApproval(method, params, `${method}:${actionName} (${resourceName})`);
					return;
				}
			}

			const res = await callRpc<Record<string, unknown>>(method, params, {
				dryRun,
				approvalId
			});
			if (!res.ok) {
				const msg = res.error?.message ?? 'Perintah ditolak oleh agen.';
				if (method === 'docker.action') containersErr = msg;
				else unitsErr = msg;
				return;
			}
			rpcNotice = dryRun
				? `Dry-run ${method} (${actionName} ${resourceName}): ${JSON.stringify(res.data ?? {})}`
				: `Berhasil menjalankan ${actionName} pada ${resourceName}.`;
			if (!dryRun) {
				if (method === 'docker.action') await loadContainers();
				else await loadUnits();
			}
		} catch (e) {
			if (e instanceof ApiError && (e.status === 428 || e.code === 'APPROVAL_REQUIRED')) {
				openProdApproval(method, params, `${method}:${actionName} (${resourceName})`);
				return;
			}
			const msg = e instanceof ApiError ? e.message : 'Gagal mengeksekusi RPC.';
			if (method === 'docker.action') containersErr = msg;
			else unitsErr = msg;
		} finally {
			actionBusyKey = '';
		}
	}

	async function startTerminal() {
		if (!node || terminalChecking) return;
		terminalCheckErr = '';
		if (node.env === 'prod') {
			terminalChecking = true;
			try {
				const grant = await findApprovedGrant(node.id, 'node.terminal', node.name);
				if (!grant) {
					openProdApproval('node.terminal', {}, `node.terminal (${node.name})`);
					return;
				}
				terminalApprovalId = grant;
				terminalActive = true;
			} catch (e) {
				terminalCheckErr =
					e instanceof ApiError ? e.message : 'Gagal memeriksa persetujuan terminal.';
			} finally {
				terminalChecking = false;
			}
			return;
		}
		terminalApprovalId = null;
		terminalActive = true;
	}

	function stopLogs() {
		if (logWs) {
			try {
				logWs.close();
			} catch {
				// ignore
			}
			logWs = null;
		}
		if (logState === 'connecting' || logState === 'streaming') {
			logState = 'closed';
			logMsg = 'Stream dihentikan.';
		}
	}

	function startLogs() {
		stopLogs();
		const target = logTarget.trim();
		if (!target || !/^[A-Za-z0-9._@-]{1,128}$/.test(target) || target.startsWith('-')) {
			logState = 'error';
			logMsg = 'Nama target tidak valid (gunakan huruf, angka, ., _, -, @ tanpa spasi).';
			return;
		}
		logLines = [];
		logState = 'connecting';
		logMsg = `Menghubungkan ke stream ${logSource}:${target}...`;

		const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
		const url = `${proto}//${window.location.host}/opsku/api/v1/nodes/${encodeURIComponent(nodeId)}/logs/ws?source=${encodeURIComponent(logSource)}&target=${encodeURIComponent(target)}&tail=${encodeURIComponent(logTail)}`;
		const sock = new WebSocket(url);
		logWs = sock;

		sock.onopen = () => {
			if (logWs !== sock) return;
			logState = 'streaming';
			logMsg = `Mengalirkan log ${logSource}: ${target}`;
		};

		sock.onmessage = (ev) => {
			if (logWs !== sock || typeof ev.data !== 'string') return;
			try {
				const frame = JSON.parse(ev.data) as {
					type?: string;
					payload?: { line?: string };
				};
				if (frame.type === 'logs.chunk' && typeof frame.payload?.line === 'string') {
					const next = [...logLines, frame.payload.line];
					logLines = next.length > 1000 ? next.slice(next.length - 1000) : next;
					if (autoScroll && logBoxEl) {
						queueMicrotask(() => {
							if (logBoxEl) logBoxEl.scrollTop = logBoxEl.scrollHeight;
						});
					}
				}
			} catch {
				// ignore malformed frame
			}
		};

		sock.onerror = () => {
			if (logWs !== sock) return;
			logState = 'error';
			logMsg = 'Stream log gagal terhubung (periksa izin operator/admin atau status agen).';
		};

		sock.onclose = () => {
			if (logWs !== sock) return;
			if (logState !== 'error') {
				logState = 'closed';
				logMsg = 'Stream log ditutup.';
			}
		};
	}

	function jumpToLogs(source: 'docker' | 'systemd', target: string) {
		logSource = source;
		logTarget = target;
		activeTab = 'logs';
		startLogs();
	}

	function switchTab(tab: typeof activeTab) {
		activeTab = tab;
		rpcNotice = '';
		if (tab === 'containers' && !containersLoaded && hasDocker) {
			void loadContainers();
		} else if (tab === 'systemd' && !unitsLoaded && hasSystemd) {
			void loadUnits();
		}
	}

	onMount(() => {
		void loadNode();
		const timer = setInterval(() => {
			if (document.visibilityState === 'visible') {
				void loadNode();
			}
		}, 10_000);
		return () => clearInterval(timer);
	});

	onDestroy(() => {
		stopLogs();
	});
</script>

<svelte:head>
	<title>{node ? `${node.name} — OpsKu` : 'Detail Server — OpsKu'}</title>
</svelte:head>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-3">
		<a href="/opsku/servers" class="clay-button-secondary">
			<ArrowLeft size={16} />
			<span>Kembali ke Servers</span>
		</a>
		<button
			type="button"
			class="clay-button-secondary"
			onclick={() => loadNode(true)}
			disabled={refreshing}
		>
			<RefreshCw size={16} class={refreshing ? 'animate-spin' : ''} />
			<span>{refreshing ? 'Menyegarkan...' : 'Segarkan'}</span>
		</button>
	</div>

	{#if err}
		<div class="status-danger flex items-center gap-2 rounded-2xl px-4 py-3 text-sm" role="alert">
			<ShieldAlert size={18} />
			<span>{err}</span>
		</div>
	{/if}

	{#if loading}
		<div class="clay-card p-6 text-sm text-muted-foreground">Memuat detail server...</div>
	{:else if notFound || !node}
		<div class="clay-card space-y-3 p-6 text-center">
			<h1 class="font-display text-xl font-bold text-foreground">Node Tidak Ditemukan</h1>
			<p class="text-sm text-muted-foreground">
				Server dengan ID <code>{nodeId}</code> tidak ada di database Core.
			</p>
			<div>
				<a href="/opsku/servers" class="clay-button-primary">Kembali ke Daftar Server</a>
			</div>
		</div>
	{:else}
		{@const st = nodeStatusMeta(node.status, node.revoked_at)}

		<!-- Header card -->
		<section class="clay-card space-y-4 p-5 sm:p-6">
			<div class="flex flex-wrap items-start justify-between gap-3">
				<div class="min-w-0 space-y-1">
					<h1 class="font-display text-2xl font-bold text-foreground sm:text-3xl">{node.name}</h1>
					<div class="font-mono text-xs text-muted-foreground">
						{node.id} · {node.agent_version ? `agen v${node.agent_version}` : 'versi agen belum dilaporkan'}
					</div>
				</div>
				<div class="flex flex-wrap items-center gap-1.5">
					<span
						class="rounded-full px-2.5 py-1 text-xs font-semibold uppercase {node.env === 'prod'
							? 'status-danger'
							: 'status-warn'}"
					>
						{node.env}
					</span>
					<span class="rounded-full px-2.5 py-1 text-xs font-semibold uppercase {st.cls}">
						{st.label}
					</span>
				</div>
			</div>

			{#if node.revoked_at}
				<div class="status-danger flex items-center gap-2 rounded-2xl px-4 py-2.5 text-sm">
					<ShieldAlert size={16} />
					<span>Node ini telah dicabut dan tidak dapat menerima perintah RPC atau terminal.</span>
				</div>
			{:else if node.metrics_stale}
				<div class="status-warn flex items-center gap-2 rounded-2xl px-4 py-2.5 text-sm">
					<AlertTriangle size={16} />
					<span>Telemetri stale · sampel terakhir {formatSeen(node.last_seen_at)}.</span>
				</div>
			{/if}

			<dl class="grid grid-cols-2 gap-3 rounded-2xl bg-elevated p-3.5 text-xs sm:grid-cols-5">
				<div>
					<dt class="text-muted-foreground">CPU</dt>
					<dd class="mt-0.5 font-mono text-sm font-bold tabular-nums text-foreground">
						{formatPct(node.last_metrics?.cpu_pct)}
					</dd>
				</div>
				<div>
					<dt class="text-muted-foreground">RAM</dt>
					<dd class="mt-0.5 font-mono text-sm font-bold tabular-nums text-foreground">
						{formatRam(node.last_metrics?.mem_used_mb, node.last_metrics?.mem_total_mb)}
					</dd>
				</div>
				<div>
					<dt class="text-muted-foreground">Disk Utama</dt>
					<dd class="mt-0.5 font-mono text-sm font-bold tabular-nums text-foreground">
						{formatDisk(node.last_metrics?.disks)}
					</dd>
				</div>
				<div>
					<dt class="text-muted-foreground">Jaringan RX / TX</dt>
					<dd class="mt-0.5 font-mono text-sm font-bold tabular-nums text-foreground">
						{formatBps(node.last_metrics?.net_rx_bps)} / {formatBps(node.last_metrics?.net_tx_bps)}
					</dd>
				</div>
				<div>
					<dt class="text-muted-foreground">Uptime</dt>
					<dd class="mt-0.5 font-mono text-sm font-bold tabular-nums text-foreground">
						{formatUptime(node.last_metrics?.uptime_sec)}
					</dd>
				</div>
			</dl>

			<div class="flex flex-wrap items-center justify-between gap-2 text-xs">
				<div class="flex flex-wrap gap-1.5">
					{#each node.capabilities as cap (cap)}
						<span class="rounded-full border border-border bg-elevated px-2.5 py-0.5 font-mono text-foreground">
							cap:{cap}
						</span>
					{/each}
					{#each node.detected_modules as mod (mod)}
						<span class="rounded-full border border-border bg-card px-2.5 py-0.5 font-mono text-muted-foreground">
							mod:{mod}
						</span>
					{/each}
				</div>
				<span class="text-muted-foreground">Terakhir aktif: {formatSeen(node.last_seen_at)}</span>
			</div>
		</section>

		<!-- Tabs -->
		<div class="flex flex-wrap gap-2" role="tablist" aria-label="Tab detail server">
			{#each [
				{ id: 'overview', label: 'Ringkasan & Grafik', icon: Activity },
				{ id: 'containers', label: 'Containers', icon: Box },
				{ id: 'systemd', label: 'Systemd', icon: Cog },
				{ id: 'terminal', label: 'Terminal', icon: TerminalIcon },
				{ id: 'logs', label: 'Live Logs', icon: ScrollText }
			] as item (item.id)}
				{@const Icon = item.icon}
				{@const active = activeTab === item.id}
				<button
					type="button"
					role="tab"
					aria-selected={active}
					class="min-h-[44px] inline-flex items-center gap-2 rounded-2xl px-4 py-2 text-sm font-semibold transition {active
						? 'bg-elevated text-primary ring-2 ring-primary'
						: 'border border-border bg-card text-foreground hover:bg-elevated'}"
					onclick={() => switchTab(item.id as typeof activeTab)}
				>
					<Icon size={16} />
					<span>{item.label}</span>
				</button>
			{/each}
		</div>

		{#if rpcNotice}
			<div class="status-ok rounded-2xl px-4 py-3 text-sm" role="status">{rpcNotice}</div>
		{/if}

		<!-- Tab Panels -->
		{#if activeTab === 'overview'}
			<Metrics nodeId={node.id} {refreshTick} />

			<section class="clay-card space-y-4 p-5">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<div>
						<h2 class="font-display text-lg font-bold text-foreground">Snapshot Host (`sys.snapshot`)</h2>
						<p class="text-xs text-muted-foreground">
							Inventaris langsung OS, kernel, dan partisi disk dari agen.
						</p>
					</div>
					<button
						type="button"
						class="clay-button-secondary"
						onclick={fetchSnapshot}
						disabled={snapshotBusy || Boolean(node.revoked_at)}
					>
						<RefreshCw size={15} class={snapshotBusy ? 'animate-spin' : ''} />
						<span>{snapshotBusy ? 'Mengambil...' : 'Ambil Snapshot'}</span>
					</button>
				</div>

				{#if snapshotErr}
					<div class="status-danger rounded-2xl px-3.5 py-2.5 text-sm" role="alert">
						{snapshotErr}
					</div>
				{:else if snapshot}
					<div class="clay-card-elevated grid gap-3 p-4 text-xs sm:grid-cols-2 lg:grid-cols-4">
						<div>
							<span class="text-muted-foreground">Hostname</span>
							<div class="mt-0.5 font-mono font-semibold text-foreground">{snapshot.hostname ?? '—'}</div>
						</div>
						<div>
							<span class="text-muted-foreground">OS / Arch</span>
							<div class="mt-0.5 font-mono font-semibold text-foreground">
								{snapshot.os ?? '—'} / {snapshot.arch ?? '—'}
							</div>
						</div>
						<div>
							<span class="text-muted-foreground">Kernel</span>
							<div class="mt-0.5 font-mono font-semibold text-foreground">{snapshot.kernel ?? '—'}</div>
						</div>
						<div>
							<span class="text-muted-foreground">Load Average</span>
							<div class="mt-0.5 font-mono font-semibold tabular-nums text-foreground">
								{snapshot.metrics?.load_avg ? snapshot.metrics.load_avg.map((n) => n.toFixed(2)).join(', ') : '—'}
							</div>
						</div>
					</div>
				{:else}
					<p class="text-xs text-muted-foreground">
						Klik "Ambil Snapshot" untuk memeriksa inventaris host terbaru via RPC.
					</p>
				{/if}
			</section>
		{:else if activeTab === 'containers'}
			<section class="clay-card space-y-4 p-5">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<div>
						<h2 class="font-display text-lg font-bold text-foreground">Kontainer Docker</h2>
						<p class="text-xs text-muted-foreground">
							Daftar kontainer via <code>docker.ps</code>. Mutasi memerlukan role operator/admin serta kapabilitas <code>deploy</code> di agen.
						</p>
					</div>
					<button
						type="button"
						class="clay-button-secondary"
						onclick={loadContainers}
						disabled={containersLoading || Boolean(node.revoked_at)}
					>
						<RefreshCw size={15} class={containersLoading ? 'animate-spin' : ''} />
						<span>Muat Kontainer</span>
					</button>
				</div>

				{#if !hasDocker}
					<div class="clay-card-elevated p-4 text-sm text-muted-foreground">
						Docker socket tidak terdeteksi pada host ini (node berjalan dalam mode bare-metal / non-Docker).
					</div>
				{:else if containersErr}
					<div class="status-danger rounded-2xl px-3.5 py-2.5 text-sm" role="alert">
						{containersErr}
					</div>
				{:else if containersLoading && !containersLoaded}
					<div class="text-sm text-muted-foreground">Memuat daftar kontainer...</div>
				{:else if containers.length === 0}
					<div class="clay-card-elevated p-5 text-center text-sm text-muted-foreground">
						Tidak ada kontainer ditemukan pada host ini.
					</div>
				{:else}
					<div class="grid gap-3">
						{#each containers as c (c.id || c.name)}
							{@const running = c.state === 'running'}
							<article class="clay-card-elevated flex flex-col justify-between gap-3 p-4 lg:flex-row lg:items-center">
								<div class="min-w-0 space-y-1">
									<div class="flex flex-wrap items-center gap-2">
										<span class="font-mono text-sm font-bold text-foreground">{c.name}</span>
										<span
											class="rounded-full px-2 py-0.5 text-xs font-semibold uppercase {running
												? 'status-ok'
												: 'status-warn'}"
										>
											{c.state}
										</span>
									</div>
									<div class="truncate font-mono text-xs text-muted-foreground">
										{c.image} · {c.status}
									</div>
									{#if c.ports}
										<div class="truncate font-mono text-xs text-muted-foreground">
											Ports: {c.ports}
										</div>
									{/if}
								</div>

								<div class="flex flex-wrap items-center gap-2">
									{#if isOperatorOrAdmin}
										<button
											type="button"
											class="clay-button-secondary"
											onclick={() => jumpToLogs('docker', c.name)}
										>
											<ScrollText size={14} />
											<span>Log</span>
										</button>
									{/if}
									{#if isOperatorOrAdmin && canDeploy && !node.revoked_at}
										{#each [
											{ action: 'start', label: 'Start', icon: Play },
											{ action: 'restart', label: 'Restart', icon: RotateCw },
											{ action: 'stop', label: 'Stop', icon: Square }
										] as act (act.action)}
											{@const Icon = act.icon}
											<button
												type="button"
												class="clay-button-secondary"
												disabled={actionBusyKey === `docker.action:${c.name}:${act.action}`}
												onclick={() =>
													runMutatingRpc(
														'docker.action',
														{ container: c.name, action: act.action },
														c.name,
														act.action,
														false
													)}
											>
												<Icon size={14} />
												<span>{act.label}</span>
											</button>
										{/each}
										{#if node.env === 'prod'}
											<button
												type="button"
												class="clay-button-secondary"
												onclick={() =>
													runMutatingRpc(
														'docker.action',
														{ container: c.name, action: 'restart' },
														c.name,
														'restart',
														true
													)}
											>
												<span>Dry-Run Restart</span>
											</button>
										{/if}
									{/if}
								</div>
							</article>
						{/each}
					</div>
				{/if}
			</section>
		{:else if activeTab === 'systemd'}
			<section class="clay-card space-y-4 p-5">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<div>
						<h2 class="font-display text-lg font-bold text-foreground">Layanan Systemd</h2>
						<p class="text-xs text-muted-foreground">
							Daftar unit via <code>svc.list</code>. Aksi unit memerlukan role operator/admin serta kapabilitas <code>ops</code> di agen.
						</p>
					</div>
					<button
						type="button"
						class="clay-button-secondary"
						onclick={loadUnits}
						disabled={unitsLoading || Boolean(node.revoked_at)}
					>
						<RefreshCw size={15} class={unitsLoading ? 'animate-spin' : ''} />
						<span>Muat Layanan</span>
					</button>
				</div>

				{#if !hasSystemd}
					<div class="clay-card-elevated p-4 text-sm text-muted-foreground">
						<code>systemd</code> tidak terdeteksi pada host ini.
					</div>
				{:else if unitsErr}
					<div class="status-danger rounded-2xl px-3.5 py-2.5 text-sm" role="alert">
						{unitsErr}
					</div>
				{:else if unitsLoading && !unitsLoaded}
					<div class="text-sm text-muted-foreground">Memuat layanan systemd...</div>
				{:else}
					<label class="block space-y-1">
						<span class="text-xs font-semibold uppercase text-muted-foreground">Filter Unit</span>
						<input
							type="search"
							class="clay-input"
							bind:value={unitSearch}
							placeholder="Contoh: nginx.service atau opsku-agent"
						/>
					</label>

					{#if filteredUnits.length === 0}
						<div class="clay-card-elevated p-5 text-center text-sm text-muted-foreground">
							Tidak ada unit systemd yang cocok.
						</div>
					{:else}
						<div class="grid gap-3">
							{#each filteredUnits as u (u.unit)}
								<article class="clay-card-elevated flex flex-col justify-between gap-3 p-4 lg:flex-row lg:items-center">
									<div class="min-w-0 space-y-1">
										<div class="flex flex-wrap items-center gap-2">
											<span class="font-mono text-sm font-bold text-foreground">{u.unit}</span>
											<span
												class="rounded-full px-2 py-0.5 text-xs font-semibold uppercase {u.active === 'active'
													? 'status-ok'
													: 'status-warn'}"
											>
												{u.active} ({u.sub})
											</span>
										</div>
										<div class="font-mono text-xs text-muted-foreground">load: {u.load}</div>
									</div>

									<div class="flex flex-wrap items-center gap-2">
										{#if isOperatorOrAdmin}
											<button
												type="button"
												class="clay-button-secondary"
												onclick={() => jumpToLogs('systemd', u.unit)}
											>
												<ScrollText size={14} />
												<span>Log</span>
											</button>
										{/if}
										{#if isOperatorOrAdmin && canOps && !node.revoked_at}
											{#each [
												{ action: 'start', label: 'Start', icon: Play },
												{ action: 'restart', label: 'Restart', icon: RotateCw },
												{ action: 'reload', label: 'Reload', icon: RefreshCw },
												{ action: 'stop', label: 'Stop', icon: Square }
											] as act (act.action)}
												{@const Icon = act.icon}
												<button
													type="button"
													class="clay-button-secondary"
													disabled={actionBusyKey === `svc.action:${u.unit}:${act.action}`}
													onclick={() =>
														runMutatingRpc(
															'svc.action',
															{ unit: u.unit, action: act.action },
															u.unit,
															act.action,
															false
														)}
												>
													<Icon size={14} />
													<span>{act.label}</span>
												</button>
											{/each}
										{/if}
									</div>
								</article>
							{/each}
						</div>
					{/if}
				{/if}
			</section>
		{:else if activeTab === 'terminal'}
			<section class="clay-card space-y-4 p-5">
				<div>
					<h2 class="font-display text-lg font-bold text-foreground">Web PTY Terminal</h2>
					<p class="text-xs text-muted-foreground">
						Sesi interaktif langsung melalui jalur WebSocket outbound agen (memerlukan <code>allow_shell</code> akun dan kapabilitas <code>shell</code> di agen).
					</p>
				</div>

				{#if terminalCheckErr}
					<div class="status-danger rounded-2xl px-3.5 py-2.5 text-sm" role="alert">
						{terminalCheckErr}
					</div>
				{/if}

				{#if node.revoked_at || node.status === 'revoked'}
					<div class="status-danger rounded-2xl p-4 text-sm">
						Node telah dicabut; terminal tidak tersedia.
					</div>
				{:else if !node.connected}
					<div class="status-warn rounded-2xl p-4 text-sm">
						Agen sedang tidak terhubung ke Core saat ini.
					</div>
				{:else if !allowShell}
					<div class="clay-card-elevated p-4 text-sm text-muted-foreground">
						Akses shell dinonaktifkan untuk akun Anda (<code>allow_shell = false</code>). Hubungi admin untuk mengaktifkan jika diperlukan.
					</div>
				{:else if userRole === 'viewer'}
					<div class="clay-card-elevated p-4 text-sm text-muted-foreground">
						Role viewer tidak diperbolehkan membuka terminal interaktif.
					</div>
				{:else if !agentShellCap}
					<div class="clay-card-elevated p-4 text-sm text-muted-foreground">
						Kapabilitas <code>shell</code> dinonaktifkan di <code>/etc/opsku-agent/agent.toml</code> pada server ini. Core tidak dapat mengaktifkannya secara jarak jauh.
					</div>
				{:else if node.env === 'prod' && !isAdmin}
					<div class="clay-card-elevated p-4 text-sm text-muted-foreground">
						Terminal node produksi hanya diizinkan untuk sesi Admin dengan persetujuan produksi.
					</div>
				{:else if terminalActive}
					<Terminal
						nodeId={node.id}
						nodeName={node.name}
						approvalId={terminalApprovalId}
						onClose={() => (terminalActive = false)}
					/>
				{:else}
					<div class="clay-card-elevated space-y-3 p-5">
						<p class="text-sm text-foreground">
							Semua prasyarat sesi terpenuhi. {node.env === 'prod'
								? 'Karena node bertipe produksi, Core akan memeriksa persetujuan produksi sekali pakai terlebih dahulu.'
								: 'Klik tombol di bawah untuk membuka sesi PTY.'}
						</p>
						<button
							type="button"
							class="clay-button-primary"
							disabled={terminalChecking}
							onclick={startTerminal}
						>
							<TerminalIcon size={16} />
							<span>{terminalChecking ? 'Memeriksa...' : 'Buka Sesi Terminal'}</span>
						</button>
					</div>
				{/if}
			</section>
		{:else}
			<section class="clay-card space-y-4 p-5">
				<div>
					<h2 class="font-display text-lg font-bold text-foreground">Live Logs</h2>
					<p class="text-xs text-muted-foreground">
						Aliran log real-time dari Docker atau <code>journalctl</code> melalui saluran terisolasi.
					</p>
				</div>

				{#if !isOperatorOrAdmin}
					<div class="clay-card-elevated p-4 text-sm text-muted-foreground">
						Role viewer tidak memiliki izin membaca aliran log langsung.
					</div>
				{:else if node.revoked_at || node.status === 'revoked'}
					<div class="status-danger rounded-2xl p-4 text-sm">
						Node telah dicabut; live logs tidak tersedia.
					</div>
				{:else}
					<form
						onsubmit={(e) => {
							e.preventDefault();
							startLogs();
						}}
						class="space-y-4"
					>
						<div class="grid gap-4 md:grid-cols-3">
							<div class="space-y-1.5">
								<span class="block text-xs font-semibold uppercase text-muted-foreground">Sumber</span>
								<ChoiceCards
									label="Sumber log"
									options={LOG_SOURCE_OPTIONS}
									bind:value={logSource}
									columns="grid-cols-2"
								/>
							</div>

							<label class="space-y-1.5">
								<span class="block text-xs font-semibold uppercase text-muted-foreground">
									{logSource === 'docker' ? 'Nama Kontainer' : 'Nama Unit Systemd'}
								</span>
								<input
									type="text"
									class="clay-input font-mono"
									required
									bind:value={logTarget}
									placeholder={logSource === 'docker' ? 'busyratech-api' : 'nginx.service'}
								/>
							</label>

							<div class="space-y-1.5">
								<span class="block text-xs font-semibold uppercase text-muted-foreground">Tail Awal</span>
								<ChoiceCards
									label="Jumlah baris tail"
									options={LOG_TAIL_OPTIONS}
									bind:value={logTail}
									columns="grid-cols-3"
								/>
							</div>
						</div>

						<div class="flex flex-wrap items-center justify-between gap-2">
							<div class="flex flex-wrap items-center gap-2">
								<button type="submit" class="clay-button-primary">
									<Play size={15} />
									<span>Mulai Stream</span>
								</button>
								{#if logState === 'connecting' || logState === 'streaming'}
									<button type="button" class="clay-button-danger" onclick={stopLogs}>
										<Square size={15} />
										<span>Hentikan</span>
									</button>
								{/if}
								<button
									type="button"
									class="clay-button-secondary"
									onclick={() => (logLines = [])}
								>
									Bersihkan
								</button>
							</div>

							<button
								type="button"
								role="switch"
								aria-checked={autoScroll}
								onclick={() => (autoScroll = !autoScroll)}
								class="clay-button-secondary"
							>
								Auto-scroll: {autoScroll ? 'Aktif' : 'Mati'}
							</button>
						</div>
					</form>

					{#if logMsg}
						<div
							class="rounded-2xl px-3.5 py-2 text-xs {logState === 'error'
								? 'status-danger'
								: logState === 'streaming'
									? 'status-ok'
									: 'bg-elevated text-muted-foreground'}"
						>
							{logMsg}
						</div>
					{/if}

					<pre
						bind:this={logBoxEl}
						class="h-[360px] overflow-auto rounded-2xl border border-border bg-[#0B1016] p-4 font-mono text-xs leading-relaxed text-[#F8FAFC]"
					>{#if logLines.length === 0}Belum ada baris log diterima.{:else}{logLines.join('\n')}{/if}</pre>
				{/if}
			</section>
		{/if}
	{/if}
</div>

{#if node}
	<ProdRequestModal
		bind:open={prodReqOpen}
		nodeId={node.id}
		nodeName={node.name}
		method={prodReqMethod}
		params={prodReqParams}
		actionLabel={prodReqLabel}
	/>
{/if}
