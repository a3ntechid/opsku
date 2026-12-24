<script lang="ts">
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import {
		Server,
		RefreshCw,
		Activity,
		ShieldAlert,
		AlertTriangle,
		ArrowRight,
		Bell,
		Database,
		Rocket,
		ShieldCheck
	} from '@lucide/svelte';
	import {
		api,
		ApiError,
		type AlertEventSummary,
		type FirewallRulesResponse,
		type FleetDeploymentSummary,
		type ManagedDatabaseSummary,
		type NodeSummary,
		type OperationSummary
	} from '#lib/api';
	import {
		formatBps,
		formatDisk,
		formatPct,
		formatRam,
		formatSeen,
		formatUnixDateTime,
		nodeStatusMeta
	} from '#lib/format';

	let nodes = $state<NodeSummary[]>([]);
	let recentDeployments = $state<FleetDeploymentSummary[]>([]);
	let recentOperations = $state<OperationSummary[]>([]);
	let recentAlertEvents = $state<AlertEventSummary[]>([]);
	let firewallRules = $state<FirewallRulesResponse['rules']>([]);
	let databases = $state<ManagedDatabaseSummary[]>([]);
	let loading = $state(true);
	let refreshing = $state(false);
	let err = $state('');
	let lastUpdated = $state<string | null>(null);
	let nowSec = $state(Math.floor(Date.now() / 1000));
	let inflight = false;

	let onlineCount = $derived(nodes.filter((n) => n.status === 'online' && !n.revoked_at).length);
	let offlineCount = $derived(nodes.filter((n) => n.status !== 'online' || Boolean(n.revoked_at)).length);
	let staleCount = $derived(nodes.filter((n) => Boolean(n.metrics_stale) && !n.revoked_at).length);
	let prodCount = $derived(nodes.filter((n) => n.env === 'prod' && !n.revoked_at).length);
	let failedDeployments = $derived(
		recentDeployments.filter((d) => d.status === 'failed' || d.status === 'rolled_back')
	);
	let expiringRules = $derived(
		firewallRules.filter(
			(r) => r.state === 'active' && r.expires_at > nowSec && r.expires_at - nowSec <= 1800
		)
	);
	let troubledDbs = $derived(
		databases.filter(
			(d) =>
				d.status === 'failed' || d.status === 'restore_blocked' || d.status === 'quarantined'
		)
	);
	let failedAlerts = $derived(
		recentAlertEvents.filter((ev) => ev.delivery_status === 'failed')
	);

	async function loadNodes(manual = false) {
		if (inflight) return;
		inflight = true;
		if (manual) refreshing = true;
		err = '';
		try {
			const [nodeRes, depRes, opRes, alertRes, fwRes, dbRes] = await Promise.allSettled([
				api<{ nodes: NodeSummary[] }>('/nodes'),
				api<{ deployments: FleetDeploymentSummary[] }>('/deployments?limit=8'),
				api<{ operations: OperationSummary[] }>('/operations?limit=8'),
				api<{ events: AlertEventSummary[] }>('/alerts/events?limit=8'),
				api<FirewallRulesResponse>('/firewall/rules'),
				api<{ databases: ManagedDatabaseSummary[] }>('/databases')
			]);
			if (nodeRes.status === 'rejected') {
				throw nodeRes.reason;
			}
			nodes = Array.isArray(nodeRes.value?.nodes) ? nodeRes.value.nodes : [];
			recentDeployments =
				depRes.status === 'fulfilled' && Array.isArray(depRes.value?.deployments)
					? depRes.value.deployments
					: [];
			recentOperations =
				opRes.status === 'fulfilled' && Array.isArray(opRes.value?.operations)
					? opRes.value.operations
					: [];
			recentAlertEvents =
				alertRes.status === 'fulfilled' && Array.isArray(alertRes.value?.events)
					? alertRes.value.events
					: [];
			firewallRules =
				fwRes.status === 'fulfilled' && Array.isArray(fwRes.value?.rules)
					? fwRes.value.rules
					: [];
			databases =
				dbRes.status === 'fulfilled' && Array.isArray(dbRes.value?.databases)
					? dbRes.value.databases
					: [];
			nowSec = Math.floor(Date.now() / 1000);
			lastUpdated = new Date().toLocaleTimeString('id-ID', {
				hour: '2-digit',
				minute: '2-digit',
				second: '2-digit'
			});
		} catch (e) {
			if (e instanceof ApiError && e.status === 401) {
				await goto('/opsku/login?next=%2Fopsku%2Fdashboard');
				return;
			}
			err = e instanceof ApiError ? e.message : 'Gagal memuat daftar server.';
		} finally {
			loading = false;
			refreshing = false;
			inflight = false;
		}
	}

	onMount(() => {
		loadNodes();
		const timer = setInterval(() => {
			if (document.visibilityState === 'visible') {
				loadNodes();
			}
		}, 10000);
		return () => clearInterval(timer);
	});
</script>

<svelte:head>
	<title>Dashboard — OpsKu</title>
</svelte:head>

<div class="space-y-6">
	<div class="flex flex-wrap items-end justify-between gap-4">
		<div>
			<h1 class="font-display text-2xl font-bold text-foreground sm:text-3xl">Ringkasan Armada</h1>
			<p class="mt-1 text-sm text-muted-foreground">
				Data langsung dari server Core tanpa data contoh.{#if lastUpdated} · Diperbarui <span class="font-mono tabular-nums">{lastUpdated}</span>{/if}
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-2">
			<a href="/opsku/servers" class="clay-button-secondary">
				<Server size={16} />
				<span>Kelola Server</span>
			</a>
			<button
				type="button"
				class="clay-button-secondary"
				onclick={() => loadNodes(true)}
				disabled={refreshing}
			>
				<RefreshCw size={16} class={refreshing ? 'animate-spin' : ''} />
				<span>{refreshing ? 'Memuat...' : 'Segarkan'}</span>
			</button>
		</div>
	</div>

	{#if err}
		<div class="status-danger flex items-center gap-2.5 rounded-2xl px-4 py-3 text-sm" role="alert">
			<ShieldAlert size={18} />
			<span>{err}</span>
		</div>
	{/if}

	{#if !loading && (offlineCount > 0 || staleCount > 0)}
		<div class="status-warn flex flex-wrap items-center justify-between gap-2 rounded-2xl px-4 py-3 text-sm" role="status">
			<div class="flex items-center gap-2">
				<AlertTriangle size={18} />
				<span>
					{offlineCount > 0 ? `${offlineCount} node belum online/terkonfirmasi` : ''}
					{offlineCount > 0 && staleCount > 0 ? ' · ' : ''}
					{staleCount > 0 ? `${staleCount} node dengan telemetri stale` : ''}
				</span>
			</div>
			<a href="/opsku/servers" class="font-semibold underline">Tinjau Armada</a>
		</div>
	{/if}

	{#if !loading && (failedDeployments.length > 0 || expiringRules.length > 0 || troubledDbs.length > 0 || failedAlerts.length > 0)}
		<section class="grid gap-2 sm:grid-cols-2" aria-label="Triase armada">
			{#if failedDeployments.length > 0}
				<a
					href="/opsku/projects"
					class="status-danger flex items-center justify-between gap-2 rounded-2xl px-4 py-3 text-sm transition hover:opacity-90"
				>
					<span class="flex items-center gap-2 font-medium">
						<Rocket size={16} class="shrink-0" />
						<span>{failedDeployments.length} deployment gagal / rollback</span>
					</span>
					<span class="text-xs font-semibold underline">Tinjau Proyek</span>
				</a>
			{/if}

			{#if expiringRules.length > 0}
				<a
					href="/opsku/firewall"
					class="status-warn flex items-center justify-between gap-2 rounded-2xl px-4 py-3 text-sm transition hover:opacity-90"
				>
					<span class="flex items-center gap-2 font-medium">
						<ShieldCheck size={16} class="shrink-0" />
						<span>{expiringRules.length} lease firewall akan kedaluwarsa (&le;30m)</span>
					</span>
					<span class="text-xs font-semibold underline">Buka Firewall</span>
				</a>
			{/if}

			{#if troubledDbs.length > 0}
				<a
					href="/opsku/databases"
					class="status-danger flex items-center justify-between gap-2 rounded-2xl px-4 py-3 text-sm transition hover:opacity-90"
				>
					<span class="flex items-center gap-2 font-medium">
						<Database size={16} class="shrink-0" />
						<span>{troubledDbs.length} database gagal / restore_blocked</span>
					</span>
					<span class="text-xs font-semibold underline">Buka Databases</span>
				</a>
			{/if}

			{#if failedAlerts.length > 0}
				<a
					href="/opsku/alerts"
					class="status-danger flex items-center justify-between gap-2 rounded-2xl px-4 py-3 text-sm transition hover:opacity-90"
				>
					<span class="flex items-center gap-2 font-medium">
						<Bell size={16} class="shrink-0" />
						<span>{failedAlerts.length} pengiriman alert gagal (3x coba)</span>
					</span>
					<span class="text-xs font-semibold underline">Cek Outbox Alert</span>
				</a>
			{/if}
		</section>
	{/if}

	<section aria-label="Statistik armada" class="grid grid-cols-2 gap-3 sm:grid-cols-4 sm:gap-4">
		<div class="clay-card p-4 sm:p-5">
			<div class="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Total Node</div>
			<div class="mt-2 font-mono text-2xl font-bold tabular-nums text-foreground">{nodes.length}</div>
		</div>
		<div class="clay-card p-4 sm:p-5">
			<div class="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Online</div>
			<div class="mt-2 font-mono text-2xl font-bold tabular-nums text-foreground">{onlineCount}</div>
		</div>
		<div class="clay-card p-4 sm:p-5">
			<div class="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Offline / Pending</div>
			<div class="mt-2 font-mono text-2xl font-bold tabular-nums text-foreground">{offlineCount}</div>
		</div>
		<div class="clay-card p-4 sm:p-5">
			<div class="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Production</div>
			<div class="mt-2 font-mono text-2xl font-bold tabular-nums text-foreground">{prodCount}</div>
		</div>
	</section>

	<section class="clay-card space-y-4 p-5 sm:p-6">
		<div class="flex items-center justify-between gap-3">
			<h2 class="flex items-center gap-2 font-display text-lg font-bold text-foreground">
				<Server size={18} />
				<span>Daftar Server</span>
			</h2>
			<span class="font-mono text-xs tabular-nums text-muted-foreground">{nodes.length} node</span>
		</div>

		{#if loading}
			<div class="grid gap-3 sm:grid-cols-2">
				{#each [1, 2] as idx (idx)}
					<div class="clay-card-elevated h-32 animate-pulse p-4"></div>
				{/each}
			</div>
		{:else if nodes.length === 0}
			<div class="clay-card-elevated space-y-2 p-6 text-center">
				<div class="mx-auto flex h-11 w-11 items-center justify-center rounded-2xl bg-card text-primary">
					<Activity size={20} />
				</div>
				<h3 class="text-base font-bold text-foreground">Belum Ada Server Terdaftar</h3>
				<p class="mx-auto max-w-md text-sm text-muted-foreground">
					Belum ada node agen yang terdaftar di database Core. Node akan tampil otomatis setelah didaftarkan dan terhubung ke <code>/api/v1/agent/ws</code>.
				</p>
			</div>
		{:else}
			<div class="grid gap-4 md:grid-cols-2">
				{#each nodes as node (node.id)}
					{@const st = nodeStatusMeta(node.status, node.revoked_at)}
					<article class="clay-card-elevated space-y-3 p-4">
						<div class="flex items-start justify-between gap-3">
							<div class="min-w-0">
								<a
									href="/opsku/servers/{encodeURIComponent(node.id)}"
									class="inline-flex items-center gap-1.5 text-base font-bold text-foreground hover:text-primary"
								>
									<span class="truncate">{node.name}</span>
									<ArrowRight size={14} />
								</a>
								<div class="mt-0.5 font-mono text-xs text-muted-foreground">
									{node.agent_version ? `agent ${node.agent_version}` : 'versi belum dilaporkan'}
								</div>
							</div>
							<div class="flex shrink-0 items-center gap-1.5">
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

						{#if node.metrics_stale && !node.revoked_at}
							<div class="status-warn flex items-center gap-1.5 rounded-xl px-2.5 py-1 text-xs">
								<AlertTriangle size={13} />
								<span>Telemetri stale</span>
							</div>
						{/if}

						<dl class="grid grid-cols-2 gap-2 rounded-2xl bg-card p-3 text-xs sm:grid-cols-4">
							<div>
								<dt class="text-muted-foreground">CPU</dt>
								<dd class="mt-0.5 font-mono font-semibold tabular-nums text-foreground">
									{formatPct(node.last_metrics?.cpu_pct)}
								</dd>
							</div>
							<div>
								<dt class="text-muted-foreground">RAM</dt>
								<dd class="mt-0.5 font-mono font-semibold tabular-nums text-foreground">
									{formatRam(node.last_metrics?.mem_used_mb, node.last_metrics?.mem_total_mb)}
								</dd>
							</div>
							<div>
								<dt class="text-muted-foreground">Disk</dt>
								<dd class="mt-0.5 font-mono font-semibold tabular-nums text-foreground">
									{formatDisk(node.last_metrics?.disks)}
								</dd>
							</div>
							<div>
								<dt class="text-muted-foreground">Net RX/TX</dt>
								<dd class="mt-0.5 font-mono font-semibold tabular-nums text-foreground">
									{formatBps(node.last_metrics?.net_rx_bps)} / {formatBps(node.last_metrics?.net_tx_bps)}
								</dd>
							</div>
						</dl>

						<div class="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
							<span>Terakhir aktif: {formatSeen(node.last_seen_at)}</span>
							<a
								href="/opsku/servers/{encodeURIComponent(node.id)}"
								class="font-semibold text-primary hover:underline"
							>
								Detail Server
							</a>
						</div>
					</article>
				{/each}
			</div>
		{/if}
	</section>

	<section class="grid gap-4 lg:grid-cols-2" aria-label="Aktivitas armada terbaru">
		<div class="clay-card space-y-3 p-5">
			<div class="flex items-center justify-between gap-2">
				<h2 class="font-display text-base font-bold text-foreground">Deployment Terbaru</h2>
				<a href="/opsku/projects" class="text-xs font-semibold text-primary hover:underline">
					Semua Proyek
				</a>
			</div>
			{#if recentDeployments.length === 0}
				<p class="text-sm text-muted-foreground">Belum ada riwayat deployment tercatat.</p>
			{:else}
				<div class="divide-y divide-border/60">
					{#each recentDeployments.slice(0, 5) as dep (dep.id)}
						<div class="flex flex-wrap items-center justify-between gap-2 py-2.5 text-sm first:pt-0 last:pb-0">
							<div class="min-w-0">
								<div class="flex flex-wrap items-center gap-1.5">
									<span class="font-semibold text-foreground">{dep.stack_name}</span>
									<span class="rounded-full bg-elevated px-2 py-0.5 text-[11px] font-mono text-muted-foreground">
										{dep.env} &middot; r{dep.revision_no}
									</span>
								</div>
								<div class="truncate text-xs text-muted-foreground">
									{dep.node_name} &middot; {formatUnixDateTime(dep.created_at)}
									{#if dep.error_message}
										&middot; <span class="text-danger">{dep.error_message}</span>
									{/if}
								</div>
							</div>
							<span
								class="rounded-full px-2.5 py-0.5 text-xs font-semibold {dep.status === 'succeeded' || dep.status === 'running'
									? 'status-ok'
									: dep.status === 'failed' || dep.status === 'rolled_back'
										? 'status-danger'
										: 'status-warn'}"
							>
								{dep.status}
							</span>
						</div>
					{/each}
				</div>
			{/if}
		</div>

		<div class="clay-card space-y-3 p-5">
			<div class="flex items-center justify-between gap-2">
				<h2 class="font-display text-base font-bold text-foreground">Operasi Terbaru</h2>
				<a href="/opsku/audit" class="text-xs font-semibold text-primary hover:underline">
					Audit &amp; Operasi
				</a>
			</div>
			{#if recentOperations.length === 0}
				<p class="text-sm text-muted-foreground">Belum ada operasi agent tercatat.</p>
			{:else}
				<div class="divide-y divide-border/60">
					{#each recentOperations.slice(0, 5) as op (op.id)}
						<div class="flex flex-wrap items-center justify-between gap-2 py-2.5 text-sm first:pt-0 last:pb-0">
							<div class="min-w-0">
								<div class="flex flex-wrap items-center gap-1.5">
									<span class="font-mono text-xs font-bold text-foreground">{op.method}</span>
									{#if op.dry_run}
										<span class="rounded-full bg-elevated px-2 py-0.5 text-[11px] font-semibold text-muted-foreground">
											DRY-RUN
										</span>
									{/if}
								</div>
								<div class="truncate text-xs text-muted-foreground">
									{op.actor} &middot; node {op.node_id.slice(0, 8)}
								</div>
							</div>
							<span
								class="rounded-full px-2.5 py-0.5 text-xs font-semibold {op.status === 'succeeded'
									? 'status-ok'
									: op.status === 'failed'
										? 'status-danger'
										: 'status-warn'}"
							>
								{op.status}
							</span>
						</div>
					{/each}
				</div>
			{/if}
		</div>
	</section>
</div>
