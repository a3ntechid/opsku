<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import {
		Server,
		Plus,
		RefreshCw,
		Trash2,
		Copy,
		Check,
		X,
		AlertTriangle,
		ArrowRight,
		ShieldAlert
	} from '@lucide/svelte';
	import { api, ApiError, findApprovedGrant, type NodeSummary } from '$lib/api';
	import {
		formatBps,
		formatDisk,
		formatPct,
		formatRam,
		formatSeen,
		nodeStatusMeta
	} from '$lib/format';
	import ChoiceCards from '$lib/components/ChoiceCards.svelte';
	import StepUpModal from '$lib/components/StepUpModal.svelte';
	import ProdRequestModal from '$lib/components/ProdRequestModal.svelte';

	let { data } = $props();
	let isAdmin = $derived(data.user?.role === 'admin');

	let nodes = $state<NodeSummary[]>([]);
	let loading = $state(true);
	let refreshing = $state(false);
	let err = $state('');
	let notice = $state('');
	let search = $state('');
	let envFilter = $state('all');
	let inflight = false;

	// Enroll modal
	let enrollOpen = $state(false);
	let enrollName = $state('');
	let enrollEnv = $state<'dev' | 'staging' | 'prod'>('dev');
	let enrollBusy = $state(false);
	let enrollErr = $state('');
	let enrollResult = $state<{
		node_id: string;
		enrollment_token: string;
		expires_at: string;
	} | null>(null);
	let copiedTag = $state('');
	let enrollDialogEl: HTMLDivElement | undefined = $state();
	let prevFocus: HTMLElement | null = null;

	// Revoke modal + step-up / prod approval
	let revokeTarget = $state<NodeSummary | null>(null);
	let revokeTyped = $state('');
	let revokeBusy = $state(false);
	let revokeErr = $state('');
	let revokeDialogEl: HTMLDivElement | undefined = $state();

	let stepUpOpen = $state(false);
	let pendingAfterStepUp: (() => void | Promise<void>) | null = null;

	let prodReqOpen = $state(false);
	let prodReqNode = $state<NodeSummary | null>(null);

	const ENV_FILTER_OPTIONS = [
		{ value: 'all', label: 'Semua' },
		{ value: 'dev', label: 'dev' },
		{ value: 'staging', label: 'staging' },
		{ value: 'prod', label: 'prod' }
	];

	const ENV_CREATE_OPTIONS = [
		{ value: 'dev', label: 'dev', description: 'Pengembangan' },
		{ value: 'staging', label: 'staging', description: 'Pra-produksi' },
		{ value: 'prod', label: 'prod', description: 'Wajib approval produksi' }
	];

	let filteredNodes = $derived.by(() => {
		const q = search.trim().toLowerCase();
		return nodes.filter((n) => {
			if (envFilter !== 'all' && n.env !== envFilter) return false;
			if (q && !n.name.toLowerCase().includes(q) && !n.id.toLowerCase().includes(q)) {
				return false;
			}
			return true;
		});
	});

	function portal(node: HTMLElement) {
		document.body.appendChild(node);
		return {
			destroy() {
				node.remove();
			}
		};
	}

	async function loadNodes(manual = false) {
		if (inflight) return;
		inflight = true;
		if (manual) refreshing = true;
		err = '';
		try {
			const res = await api<{ nodes: NodeSummary[] }>('/nodes');
			nodes = Array.isArray(res?.nodes) ? res.nodes : [];
		} catch (e) {
			if (e instanceof ApiError && e.status === 401) {
				await goto('/opsku/login?next=%2Fopsku%2Fservers');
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
		void loadNodes();
		const timer = setInterval(() => {
			if (document.visibilityState === 'visible') {
				void loadNodes();
			}
		}, 10_000);
		return () => clearInterval(timer);
	});

	onDestroy(() => {
		prevFocus?.focus();
	});

	function openEnroll() {
		prevFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
		enrollName = '';
		enrollEnv = 'dev';
		enrollErr = '';
		enrollResult = null;
		enrollOpen = true;
		queueMicrotask(() => enrollDialogEl?.focus());
	}

	function closeEnroll() {
		enrollOpen = false;
		prevFocus?.focus();
	}

	async function submitEnroll(e: SubmitEvent) {
		e.preventDefault();
		if (enrollBusy || !enrollName.trim()) return;
		enrollBusy = true;
		enrollErr = '';
		try {
			enrollResult = await api<{
				node_id: string;
				enrollment_token: string;
				expires_at: string;
			}>('/nodes', {
				method: 'POST',
				body: JSON.stringify({ name: enrollName.trim(), env: enrollEnv })
			});
			await loadNodes();
		} catch (e) {
			enrollErr = e instanceof ApiError ? e.message : 'Gagal membuat token pendaftaran.';
		} finally {
			enrollBusy = false;
		}
	}

	function installCommand(token: string): string {
		const coreUrl =
			typeof window !== 'undefined'
				? `${window.location.origin}/opsku`
				: 'https://busyratech.web.id/opsku';
		return `curl -fsSL https://github.com/busyra-tech/opsku/releases/download/v0.1.4/install-agent.sh -o install-agent.sh\nsudo bash install-agent.sh --release v0.1.4 ${coreUrl} ${token}`;
	}

	async function copyText(tag: string, text: string) {
		try {
			await navigator.clipboard.writeText(text);
			copiedTag = tag;
			setTimeout(() => {
				if (copiedTag === tag) copiedTag = '';
			}, 2000);
		} catch {
			enrollErr = 'Clipboard tidak tersedia. Salin teks secara manual.';
		}
	}

	function openRevoke(node: NodeSummary) {
		prevFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
		revokeTarget = node;
		revokeTyped = '';
		revokeErr = '';
		queueMicrotask(() => revokeDialogEl?.focus());
	}

	function closeRevoke() {
		revokeTarget = null;
		revokeTyped = '';
		revokeErr = '';
		prevFocus?.focus();
	}

	async function executeRevoke() {
		if (!revokeTarget || revokeBusy) return;
		const node = revokeTarget;
		if (revokeTyped.trim() !== node.name) return;

		revokeBusy = true;
		revokeErr = '';
		try {
			let approvalId: string | null = null;
			if (node.env === 'prod') {
				approvalId = await findApprovedGrant(node.id, 'node.revoke', node.name);
				if (!approvalId) {
					closeRevoke();
					prodReqNode = node;
					prodReqOpen = true;
					return;
				}
			}
			const qs = approvalId ? `?approval_id=${encodeURIComponent(approvalId)}` : '';
			await api(`/nodes/${encodeURIComponent(node.id)}${qs}`, { method: 'DELETE' });
			closeRevoke();
			notice = `Node ${node.name} berhasil dicabut.`;
			await loadNodes();
		} catch (e) {
			if (e instanceof ApiError && e.code === 'STEP_UP_REQUIRED') {
				pendingAfterStepUp = executeRevoke;
				stepUpOpen = true;
				return;
			}
			if (e instanceof ApiError && (e.status === 428 || e.code === 'APPROVAL_REQUIRED')) {
				const targetNode = revokeTarget;
				closeRevoke();
				prodReqNode = targetNode;
				prodReqOpen = true;
				return;
			}
			revokeErr = e instanceof ApiError ? e.message : 'Gagal mencabut node.';
		} finally {
			revokeBusy = false;
		}
	}

	async function onStepUpDone() {
		const fn = pendingAfterStepUp;
		pendingAfterStepUp = null;
		if (fn) await fn();
	}

	function onKeydown(e: KeyboardEvent) {
		if (e.key === 'Escape') {
			if (enrollOpen) {
				e.preventDefault();
				closeEnroll();
			} else if (revokeTarget) {
				e.preventDefault();
				closeRevoke();
			}
		}
	}
</script>

<svelte:window onkeydown={onKeydown} />

<svelte:head>
	<title>Servers — OpsKu</title>
</svelte:head>

<div class="space-y-6">
	<div class="flex flex-wrap items-end justify-between gap-4">
		<div>
			<h1 class="font-display text-2xl font-bold text-foreground sm:text-3xl">Server &amp; Agen</h1>
			<p class="mt-1 text-sm text-muted-foreground">
				Kelola node armada, status koneksi outbound Ed25519, telemetri, kontainer, dan layanan systemd.
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-2">
			<button
				type="button"
				class="clay-button-secondary"
				onclick={() => loadNodes(true)}
				disabled={refreshing}
			>
				<RefreshCw size={16} class={refreshing ? 'animate-spin' : ''} />
				<span>{refreshing ? 'Menyegarkan...' : 'Segarkan'}</span>
			</button>
			{#if isAdmin}
				<button type="button" class="clay-button-primary" onclick={openEnroll}>
					<Plus size={16} />
					<span>Daftarkan Node</span>
				</button>
			{/if}
		</div>
	</div>

	{#if err}
		<div class="status-danger flex items-center gap-2 rounded-2xl px-4 py-3 text-sm" role="alert">
			<ShieldAlert size={18} />
			<span>{err}</span>
		</div>
	{/if}

	{#if notice}
		<div class="status-ok rounded-2xl px-4 py-3 text-sm" role="status">{notice}</div>
	{/if}

	<section class="clay-card space-y-4 p-4 sm:p-5">
		<div class="grid gap-3 md:grid-cols-[minmax(0,1fr)_auto] md:items-end">
			<label class="block space-y-1">
				<span class="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
					Cari Node
				</span>
				<input
					type="search"
					class="clay-input"
					bind:value={search}
					placeholder="Cari nama server atau UUID..."
				/>
			</label>
			<div class="space-y-1">
				<span class="block text-xs font-semibold uppercase tracking-wide text-muted-foreground">
					Environment
				</span>
				<ChoiceCards
					label="Filter environment"
					options={ENV_FILTER_OPTIONS}
					bind:value={envFilter}
					columns="grid-cols-2 sm:grid-cols-4"
				/>
			</div>
		</div>
	</section>

	{#if loading}
		<div class="grid gap-4 md:grid-cols-2">
			{#each [1, 2] as idx (idx)}
				<div class="clay-card h-44 animate-pulse p-5"></div>
			{/each}
		</div>
	{:else if filteredNodes.length === 0}
		<div class="clay-card p-8 text-center">
			<div class="mx-auto mb-3 flex h-12 w-12 items-center justify-center rounded-2xl bg-elevated text-primary">
				<Server size={22} />
			</div>
			<h2 class="text-base font-bold text-foreground">
				{nodes.length === 0 ? 'Belum Ada Server Terdaftar' : 'Tidak Ada Node yang Cocok'}
			</h2>
			<p class="mx-auto mt-1 max-w-md text-sm text-muted-foreground">
				{nodes.length === 0
					? 'Terbitkan token pendaftaran 10 menit dan jalankan skrip pemasang agen di VPS target.'
					: 'Ubah kata kunci pencarian atau filter environment untuk melihat node lainnya.'}
			</p>
		</div>
	{:else}
		<div class="grid gap-4 md:grid-cols-2">
			{#each filteredNodes as node (node.id)}
				{@const st = nodeStatusMeta(node.status, node.revoked_at)}
				<article class="clay-card flex flex-col justify-between gap-4 p-5">
					<div class="space-y-3">
						<div class="flex items-start justify-between gap-3">
							<div class="min-w-0">
								<a
									href="/opsku/servers/{encodeURIComponent(node.id)}"
									class="inline-flex items-center gap-1.5 text-base font-bold text-foreground hover:text-primary"
								>
									<span class="truncate">{node.name}</span>
									<ArrowRight size={15} />
								</a>
								<div class="mt-0.5 truncate font-mono text-xs text-muted-foreground">
									{node.id}
								</div>
							</div>
							<div class="flex shrink-0 flex-wrap items-center justify-end gap-1.5">
								<span
									class="rounded-full px-2.5 py-0.5 text-xs font-semibold uppercase {node.env === 'prod'
										? 'status-danger'
										: 'status-warn'}"
								>
									{node.env}
								</span>
								<span class="rounded-full px-2.5 py-0.5 text-xs font-semibold uppercase {st.cls}">
									{st.label}
								</span>
							</div>
						</div>

						{#if node.metrics_stale && !node.revoked_at}
							<div class="status-warn flex items-center gap-1.5 rounded-xl px-3 py-1.5 text-xs">
								<AlertTriangle size={14} />
								<span>Telemetri stale · cek koneksi agen</span>
							</div>
						{/if}

						<dl class="grid grid-cols-2 gap-2 rounded-2xl bg-elevated p-3 text-xs sm:grid-cols-4">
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

						<div class="flex flex-wrap gap-1.5 text-xs">
							{#each node.capabilities as cap (cap)}
								<span class="rounded-full border border-border bg-elevated px-2 py-0.5 font-mono text-foreground">
									cap:{cap}
								</span>
							{/each}
							{#each node.detected_modules as mod (mod)}
								<span class="rounded-full border border-border bg-card px-2 py-0.5 font-mono text-muted-foreground">
									mod:{mod}
								</span>
							{/each}
						</div>
					</div>

					<div class="flex flex-wrap items-center justify-between gap-2 border-t border-border pt-3 text-xs text-muted-foreground">
						<div class="space-y-0.5">
							<div>{node.agent_version ? `Agen v${node.agent_version}` : 'Agen belum melapor'}</div>
							<div>Aktif: {formatSeen(node.last_seen_at)}</div>
						</div>
						<div class="flex items-center gap-2">
							{#if isAdmin && !node.revoked_at}
								<button
									type="button"
									class="clay-button-danger"
									onclick={() => openRevoke(node)}
								>
									<Trash2 size={14} />
									<span>Cabut</span>
								</button>
							{/if}
							<a
								href="/opsku/servers/{encodeURIComponent(node.id)}"
								class="clay-button-secondary"
							>
								<span>Detail</span>
								<ArrowRight size={14} />
							</a>
						</div>
					</div>
				</article>
			{/each}
		</div>
	{/if}
</div>

<!-- Enroll Node Modal -->
{#if enrollOpen}
	<div
		use:portal
		class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4"
		role="presentation"
	>
		<div
			bind:this={enrollDialogEl}
			role="dialog"
			aria-modal="true"
			aria-labelledby="enroll-title"
			tabindex="-1"
			class="clay-card max-h-[90dvh] w-full max-w-xl overflow-y-auto p-6"
		>
			<div class="mb-4 flex items-start justify-between gap-3">
				<div>
					<h2 id="enroll-title" class="text-lg font-bold text-foreground">
						Daftarkan Node Baru
					</h2>
					<p class="text-xs text-muted-foreground">
						Token pendaftaran sekali pakai berlaku 10 menit. Agen memulai dalam mode <code>observe</code>.
					</p>
				</div>
				<button
					type="button"
					class="clay-button-secondary !min-h-[44px] !min-w-[44px] !p-0"
					aria-label="Tutup dialog"
					onclick={closeEnroll}
				>
					<X size={18} />
				</button>
			</div>

			{#if enrollErr}
				<div class="status-danger mb-4 rounded-2xl px-3.5 py-2.5 text-sm" role="alert">
					{enrollErr}
				</div>
			{/if}

			{#if enrollResult}
				<div class="space-y-4">
					<div class="status-ok rounded-2xl p-4 text-sm">
						<div class="font-bold">Token Pendaftaran Terbit</div>
						<div class="mt-1 font-mono text-xs">Node ID: {enrollResult.node_id}</div>
						<div class="font-mono text-xs">Kedaluwarsa: {formatSeen(enrollResult.expires_at)}</div>
					</div>

					<div class="space-y-1.5">
						<div class="flex items-center justify-between">
							<span class="text-xs font-semibold uppercase text-muted-foreground">Token</span>
							<button
								type="button"
								class="clay-button-secondary !min-h-[36px] !px-3 !py-1 text-xs"
								onclick={() => copyText('tok', enrollResult?.enrollment_token ?? '')}
							>
								{#if copiedTag === 'tok'}
									<Check size={14} />
									<span>Disalin</span>
								{:else}
									<Copy size={14} />
									<span>Salin Token</span>
								{/if}
							</button>
						</div>
						<pre class="overflow-x-auto rounded-2xl bg-elevated p-3 font-mono text-xs text-foreground">{enrollResult.enrollment_token}</pre>
					</div>

					<div class="space-y-1.5">
						<div class="flex items-center justify-between">
							<span class="text-xs font-semibold uppercase text-muted-foreground">
								Perintah Instalasi (VPS Linux)
							</span>
							<button
								type="button"
								class="clay-button-secondary !min-h-[36px] !px-3 !py-1 text-xs"
								onclick={() => copyText('cmd', installCommand(enrollResult?.enrollment_token ?? ''))}
							>
								{#if copiedTag === 'cmd'}
									<Check size={14} />
									<span>Disalin</span>
								{:else}
									<Copy size={14} />
									<span>Salin Perintah</span>
								{/if}
							</button>
						</div>
						<pre class="overflow-x-auto rounded-2xl bg-elevated p-3 font-mono text-xs text-foreground">{installCommand(enrollResult.enrollment_token)}</pre>
					</div>

					<p class="text-xs text-muted-foreground">
						Untuk mengaktifkan <code>ops</code>, <code>deploy</code>, atau <code>shell</code> pada node tersebut, ubah secara lokal di <code>/etc/opsku-agent/agent.toml</code> pada VPS.
					</p>

					<div class="flex justify-end">
						<button type="button" class="clay-button-primary" onclick={closeEnroll}>Selesai</button>
					</div>
				</div>
			{:else}
				<form onsubmit={submitEnroll} class="space-y-4">
					<label class="block space-y-1.5">
						<span class="text-sm font-semibold text-foreground">Nama Server</span>
						<input
							type="text"
							class="clay-input"
							required
							maxlength="128"
							bind:value={enrollName}
							placeholder="Contoh: vps-app-01"
						/>
					</label>

					<div class="space-y-1.5">
						<span class="block text-sm font-semibold text-foreground">Environment</span>
						<ChoiceCards
							label="Environment node"
							options={ENV_CREATE_OPTIONS}
							bind:value={enrollEnv}
						/>
					</div>

					<div class="flex justify-end gap-2 pt-2">
						<button type="button" class="clay-button-secondary" onclick={closeEnroll}>Batal</button>
						<button
							type="submit"
							class="clay-button-primary"
							disabled={enrollBusy || !enrollName.trim()}
						>
							<Plus size={16} />
							<span>{enrollBusy ? 'Menerbitkan...' : 'Terbitkan Token 10m'}</span>
						</button>
					</div>
				</form>
			{/if}
		</div>
	</div>
{/if}

<!-- Revoke Confirmation Modal -->
{#if revokeTarget}
	<div
		use:portal
		class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4"
		role="presentation"
	>
		<div
			bind:this={revokeDialogEl}
			role="dialog"
			aria-modal="true"
			aria-labelledby="revoke-title"
			tabindex="-1"
			class="clay-card max-h-[90dvh] w-full max-w-md overflow-y-auto p-6"
		>
			<div class="mb-3 flex items-start justify-between gap-3">
				<div>
					<h2 id="revoke-title" class="text-lg font-bold text-foreground">Cabut Akses Node</h2>
					<p class="text-xs text-muted-foreground">
						Koneksi agen akan langsung diputus dan tidak dapat mengirim telemetri atau menerima RPC lagi.
					</p>
				</div>
				<button
					type="button"
					class="clay-button-secondary !min-h-[44px] !min-w-[44px] !p-0"
					aria-label="Tutup dialog"
					onclick={closeRevoke}
				>
					<X size={18} />
				</button>
			</div>

			{#if revokeErr}
				<div class="status-danger mb-3 rounded-2xl px-3.5 py-2.5 text-sm" role="alert">
					{revokeErr}
				</div>
			{/if}

			<form
				onsubmit={(e) => {
					e.preventDefault();
					void executeRevoke();
				}}
				class="space-y-4"
			>
				<label class="block space-y-1.5">
					<span class="text-sm font-semibold text-foreground">
						Ketik nama node: <span class="font-mono text-primary">{revokeTarget.name}</span>
					</span>
					<input
						type="text"
						class="clay-input font-mono"
						required
						autocomplete="off"
						bind:value={revokeTyped}
						placeholder={revokeTarget.name}
					/>
				</label>

				<div class="flex justify-end gap-2">
					<button type="button" class="clay-button-secondary" onclick={closeRevoke}>Batal</button>
					<button
						type="submit"
						class="clay-button-danger"
						disabled={revokeBusy || revokeTyped.trim() !== revokeTarget.name}
					>
						<Trash2 size={16} />
						<span>{revokeBusy ? 'Mencabut...' : 'Cabut Node'}</span>
					</button>
				</div>
			</form>
		</div>
	</div>
{/if}

<StepUpModal bind:open={stepUpOpen} totpEnabled={data.totpEnabled ?? false} onVerified={onStepUpDone} />

{#if prodReqNode}
	<ProdRequestModal
		bind:open={prodReqOpen}
		nodeId={prodReqNode.id}
		nodeName={prodReqNode.name}
		method="node.revoke"
		params={{}}
		actionLabel="node.revoke ({prodReqNode.name})"
	/>
{/if}
