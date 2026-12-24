<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import {
		ShieldCheck,
		Plus,
		RefreshCw,
		Trash2,
		ShieldAlert,
		CheckCircle2,
		X,
		Lock,
		Clock,
		Zap
	} from '@lucide/svelte';
	import {
		api,
		ApiError,
		setCsrfToken,
		type AuthMeResponse,
		type FirewallRuleSummary,
		type FirewallRulesResponse,
		type NodeSummary
	} from '#lib/api';
	import ChoiceCards from '#lib/components/ChoiceCards.svelte';
	import StepUpModal from '#lib/components/StepUpModal.svelte';

	let { data } = $props();
	let isAdmin = $derived(data.user?.role === 'admin');

	let rules = $state<FirewallRuleSummary[]>([]);
	let nodes = $state<NodeSummary[]>([]);
	let detectedIp = $state<string | null>(null);
	let quickAllowAvailable = $state(false);
	let quickAllowReason = $state<string | null>(null);
	let nowSec = $state(Math.floor(Date.now() / 1000));
	let loading = $state(true);
	let syncing = $state(false);
	let err = $state('');
	let notice = $state('');

	let stepUpOpen = $state(false);
	let pendingAfterStepUp: (() => void | Promise<void>) | null = null;

	// Quick Allow My IP (1h) bar
	let quickNodeId = $state('');
	let quickPort = $state(5432);
	let quickApprovalId = $state('');
	let quickBusy = $state(false);

	// Custom lease modal
	let modalOpen = $state(false);
	let formNodeId = $state('');
	let formRuleName = $state('');
	let formIface = $state('eth0');
	let formDestIp = $state('0.0.0.0');
	let formPort = $state(5432);
	let formSources = $state('');
	let formTtlPreset = $state<'300' | '3600' | '14400'>('3600');
	let formTtlCustom = $state(3600);
	let formApprovalId = $state('');
	let formBusy = $state(false);
	let formErr = $state('');

	// Per-rule confirm/action
	let confirmRevokeId = $state<string | null>(null);
	let busyRuleId = $state<string | null>(null);
	let revokeApprovalById = $state<Record<string, string>>({});

	let pollTimer: ReturnType<typeof setInterval> | null = null;
	let clockTimer: ReturnType<typeof setInterval> | null = null;

	const TTL_OPTIONS = [
		{ value: '300', label: '5 Menit', description: '300 detik' },
		{ value: '3600', label: '1 Jam', description: '3600 detik' },
		{ value: '14400', label: '4 Jam', description: '14400 detik' }
	];

	let leaseCapableNodes = $derived(
		nodes.filter((n) => !n.revoked_at && (n.features?.includes('fw_lease_v1') ?? false))
	);
	let nodeOptions = $derived(
		leaseCapableNodes.map((n) => ({
			value: n.id,
			label: n.name,
			description: `${n.env} · ${n.status}`
		}))
	);

	function portal(node: HTMLElement) {
		document.body.appendChild(node);
		return {
			destroy() {
				node.remove();
			}
		};
	}

	function onKeydown(e: KeyboardEvent) {
		if (e.key === 'Escape' && modalOpen) {
			modalOpen = false;
			formErr = '';
		}
	}

	$effect(() => {
		formTtlCustom = Number(formTtlPreset);
	});

	function formatRemaining(rule: FirewallRuleSummary, now: number): string {
		if (rule.state === 'expired' || rule.state === 'revoked') return rule.state;
		const diff = rule.expires_at - now;
		if (diff <= 0) return 'kedaluwarsa (menunggu konfirmasi agen)';
		const hrs = Math.floor(diff / 3600);
		const mins = Math.floor((diff % 3600) / 60);
		const secs = diff % 60;
		if (hrs > 0) return `${hrs}j ${String(mins).padStart(2, '0')}m ${String(secs).padStart(2, '0')}d`;
		return `${String(mins).padStart(2, '0')}m ${String(secs).padStart(2, '0')}d`;
	}

	function statePillClass(state: string): string {
		if (state === 'active') return 'status-ok';
		if (state === 'pending' || state === 'awaiting_approval' || state === 'revoke_pending') {
			return 'status-warn';
		}
		if (state === 'revoked' || state === 'expired') return 'bg-elevated text-muted-foreground';
		return 'status-danger';
	}

	async function loadAll(quiet = false) {
		if (syncing) return;
		syncing = true;
		if (!quiet) loading = true;
		err = '';
		try {
			const [fwRes, nodeRes] = await Promise.all([
				api<FirewallRulesResponse>('/firewall/rules'),
				api<{ nodes: NodeSummary[] }>('/nodes')
			]);
			rules = fwRes.rules ?? [];
			detectedIp = fwRes.detected_ip ?? null;
			quickAllowAvailable = Boolean(fwRes.quick_allow_available && fwRes.detected_ip);
			quickAllowReason = fwRes.quick_allow_reason ?? null;
			nodes = nodeRes.nodes ?? [];
			if (!quickNodeId && leaseCapableNodes.length > 0) {
				quickNodeId = leaseCapableNodes[0].id;
			}
		} catch (e) {
			err = e instanceof ApiError ? e.message : 'Gagal memuat aturan firewall TTL.';
		} finally {
			loading = false;
			syncing = false;
		}
	}

	onMount(async () => {
		try {
			const me = await api<AuthMeResponse>('/auth/me');
			setCsrfToken(me.csrf);
		} catch {
			// session handled globally
		}
		await loadAll();
		clockTimer = setInterval(() => {
			nowSec = Math.floor(Date.now() / 1000);
		}, 1000);
		pollTimer = setInterval(() => {
			if (document.visibilityState === 'visible') {
				void loadAll(true);
			}
		}, 10_000);
	});

	onDestroy(() => {
		if (clockTimer) clearInterval(clockTimer);
		if (pollTimer) clearInterval(pollTimer);
	});

	async function quickAllowMyIp() {
		if (quickBusy || !quickAllowAvailable) return;
		err = '';
		notice = '';
		if (!quickNodeId) {
			err = 'Belum ada node aktif dengan kapabilitas fw_lease_v1.';
			return;
		}
		quickBusy = true;
		try {
			const res = await api<{ rule_name: string; state: string; request_id?: string }>(
				'/firewall/rules',
				{
					method: 'POST',
					body: JSON.stringify({
						node_id: quickNodeId,
						port: Number(quickPort),
						protocol: 'tcp',
						allow_my_ip: true,
						ttl_secs: 3600,
						approval_id: quickApprovalId.trim() || undefined
					})
				}
			);
			notice = res.request_id
				? `Permintaan Allow My IP pada produksi menunggu approval (${res.request_id}).`
				: `Akses TCP port ${quickPort} dibuka 1 jam untuk ${detectedIp} (${res.state}).`;
			await loadAll(true);
		} catch (e) {
			if (e instanceof ApiError && e.code === 'STEP_UP_REQUIRED') {
				pendingAfterStepUp = () => quickAllowMyIp();
				stepUpOpen = true;
				return;
			}
			err = e instanceof ApiError ? e.message : 'Gagal menerapkan aturan Allow My IP.';
		} finally {
			quickBusy = false;
		}
	}

	function openCreateModal() {
		formNodeId = leaseCapableNodes[0]?.id ?? '';
		formRuleName = '';
		formIface = 'eth0';
		formDestIp = '0.0.0.0';
		formPort = 5432;
		formSources = detectedIp ?? '';
		formTtlPreset = '3600';
		formTtlCustom = 3600;
		formApprovalId = '';
		formErr = '';
		modalOpen = true;
	}

	async function submitCustomRule(e: SubmitEvent) {
		e.preventDefault();
		if (formBusy) return;
		formErr = '';
		if (!formNodeId) {
			formErr = 'Pilih node berkemampuan fw_lease_v1 terlebih dahulu.';
			return;
		}
		const sourceList = formSources
			.split(',')
			.map((s) => s.trim())
			.filter(Boolean);
		if (sourceList.length === 0) {
			formErr = 'Masukkan minimal 1 IPv4/CIDR sumber yang diizinkan.';
			return;
		}
		formBusy = true;
		try {
			const res = await api<{ rule_name: string; state: string; request_id?: string }>(
				'/firewall/rules',
				{
					method: 'POST',
					body: JSON.stringify({
						node_id: formNodeId,
						rule_name: formRuleName.trim() || undefined,
						iface: formIface.trim(),
						dest_ip: formDestIp.trim(),
						port: Number(formPort),
						protocol: 'tcp',
						source_ips: sourceList,
						ttl_secs: Number(formTtlCustom),
						approval_id: formApprovalId.trim() || undefined
					})
				}
			);
			modalOpen = false;
			notice = res.request_id
				? `Aturan firewall produksi menunggu approval admin (${res.request_id}).`
				: `Lease firewall ${res.rule_name} dibuat dengan status ${res.state}.`;
			await loadAll(true);
		} catch (e) {
			if (e instanceof ApiError && e.code === 'STEP_UP_REQUIRED') {
				pendingAfterStepUp = () => {
					modalOpen = true;
				};
				stepUpOpen = true;
				return;
			}
			formErr = e instanceof ApiError ? e.message : 'Gagal membuat aturan TTL firewall.';
		} finally {
			formBusy = false;
		}
	}

	async function revokeRule(rule: FirewallRuleSummary) {
		if (busyRuleId) return;
		busyRuleId = rule.id;
		err = '';
		notice = '';
		try {
			const appr = revokeApprovalById[rule.id]?.trim() || undefined;
			const res = await api<{ state: string; last_error?: string }>(
				`/firewall/rules/${encodeURIComponent(rule.id)}/revoke`,
				{
					method: 'POST',
					body: appr ? JSON.stringify({ approval_id: appr }) : undefined
				}
			);
			confirmRevokeId = null;
			notice = `Aturan ${rule.rule_name} diperbarui ke status ${res.state}.`;
			await loadAll(true);
		} catch (e) {
			if (e instanceof ApiError && e.code === 'STEP_UP_REQUIRED') {
				pendingAfterStepUp = () => revokeRule(rule);
				stepUpOpen = true;
				return;
			}
			confirmRevokeId = null;
			err = e instanceof ApiError ? e.message : 'Gagal mencabut izin firewall.';
			await loadAll(true);
		} finally {
			busyRuleId = null;
		}
	}
</script>

<svelte:head>
	<title>TTL Firewall Access — OpsKu</title>
</svelte:head>

<svelte:window onkeydown={onKeydown} />

<div class="space-y-6">
	<div class="flex flex-wrap items-start justify-between gap-4">
		<div>
			<h1 class="font-display text-2xl font-bold text-foreground sm:text-3xl">
				TTL Firewall Access
			</h1>
			<p class="text-sm text-muted-foreground">
				Whitelist TCP/IPv4 sementara dengan lease independen per node; kebijakan baseline deny tetap aktif saat lease berakhir atau offline.
			</p>
		</div>
		<div class="flex flex-wrap gap-2">
			<button type="button" class="clay-button-secondary" onclick={() => loadAll()}>
				<RefreshCw size={15} />
				<span>Muat Ulang</span>
			</button>
			{#if isAdmin}
				<button type="button" class="clay-button-primary" onclick={openCreateModal}>
					<Plus size={15} />
					<span>Tambah Lease TCP</span>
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
		<div class="status-ok flex items-center gap-2 rounded-2xl px-4 py-3 text-sm" role="status">
			<CheckCircle2 size={18} />
			<span>{notice}</span>
		</div>
	{/if}

	<!-- Quick Allow My IP (1h) Card -->
	{#if isAdmin}
		<section class="clay-card space-y-3 p-5">
			<div class="flex flex-wrap items-center justify-between gap-2">
				<div class="flex items-center gap-2">
					<Zap size={18} class="text-primary" />
					<h2 class="font-display text-base font-bold text-foreground">
						Akses Cepat: Allow My IP (1 Jam)
					</h2>
				</div>
				{#if quickAllowAvailable && detectedIp}
					<span class="status-ok rounded-full px-3 py-0.5 font-mono text-xs font-semibold">
						IP Terdeteksi: {detectedIp}
					</span>
				{:else}
					<span class="status-warn rounded-full px-3 py-0.5 text-xs font-semibold">
						Quick IP Nonaktif
					</span>
				{/if}
			</div>

			{#if quickAllowAvailable && detectedIp}
				{#if leaseCapableNodes.length === 0}
					<div class="status-warn rounded-2xl px-3 py-2 text-xs">
						Belum ada node online dengan fitur <code>fw_lease_v1</code>; agen versi lama tidak mendukung lease terkelola.
					</div>
				{:else}
					<div class="grid gap-3 sm:grid-cols-3">
						<div class="sm:col-span-3">
							<ChoiceCards
								label="Pilih Node"
								options={nodeOptions}
								bind:value={quickNodeId}
								columns="sm:grid-cols-3"
							/>
						</div>
						<label class="block space-y-1 text-xs">
							<span class="font-medium text-foreground">Port TCP Tujuan</span>
							<input type="number" min="1" max="65535" class="clay-input font-mono" bind:value={quickPort} />
						</label>
						<label class="block space-y-1 text-xs">
							<span class="font-medium text-foreground">Approval ID (opsional prod)</span>
							<input type="text" class="clay-input font-mono" bind:value={quickApprovalId} />
						</label>
						<div class="flex items-end">
							<button
								type="button"
								class="clay-button-primary w-full"
								disabled={quickBusy}
								onclick={quickAllowMyIp}
							>
								<ShieldCheck size={15} />
								<span>{quickBusy ? 'Memproses...' : 'Allow My IP (1h)'}</span>
							</button>
						</div>
					</div>
				{/if}
			{:else}
				<p class="text-xs text-muted-foreground">
					{quickAllowReason ?? 'IP klien tidak dapat dipastikan tanpa proxy tepercaya; gunakan form Lease TCP manual dengan CIDR spesifik.'}
				</p>
			{/if}
		</section>
	{/if}

	<!-- Active & Historical Firewall Rules -->
	{#if loading}
		<div class="clay-card p-6 text-sm text-muted-foreground">Memuat daftar lease firewall...</div>
	{:else if rules.length === 0}
		<div class="clay-card space-y-3 p-8 text-center">
			<ShieldCheck size={28} class="mx-auto text-muted-foreground" />
			<div class="font-display text-base font-semibold text-foreground">
				Belum Ada Aturan Whitelist Sementara
			</div>
			<p class="mx-auto max-w-md text-sm text-muted-foreground">
				Gunakan whitelist berbatas waktu (TTL 60–86400 detik) untuk akses debug atau database tanpa membuka port publik permanen.
			</p>
		</div>
	{:else}
		<div class="grid gap-4 md:grid-cols-2">
			{#each rules as rule (rule.id)}
				<article class="clay-card flex flex-col justify-between gap-4 p-5">
					<div class="space-y-2.5">
						<div class="flex flex-wrap items-center justify-between gap-2">
							<div class="flex items-center gap-2">
								<span class="font-mono text-sm font-bold text-foreground">{rule.rule_name}</span>
								<span class="rounded-full bg-elevated px-2.5 py-0.5 font-mono text-xs text-muted-foreground">
									TCP/{rule.port}
								</span>
							</div>
							<span
								class="rounded-full px-2.5 py-0.5 text-xs font-semibold {statePillClass(
									rule.state
								)}"
							>
								{rule.state}
							</span>
						</div>

						<div class="grid grid-cols-2 gap-2 rounded-2xl bg-elevated px-3.5 py-2.5 text-xs">
							<div>
								<div class="text-muted-foreground">Node · Iface</div>
								<div class="font-semibold text-foreground">{rule.node_name} · {rule.iface}</div>
							</div>
							<div>
								<div class="text-muted-foreground">Sisa Masa Aktif</div>
								<div class="flex items-center gap-1 font-mono font-semibold text-foreground">
									<Clock size={12} />
									<span>{formatRemaining(rule, nowSec)}</span>
								</div>
							</div>
							<div class="col-span-2">
								<div class="text-muted-foreground">Sumber IPv4/CIDR Diizinkan</div>
								<div class="font-mono text-foreground">{rule.source_ips.join(', ')}</div>
							</div>
						</div>

						{#if rule.last_error}
							<div class="status-danger rounded-2xl px-3 py-2 text-xs">
								{rule.last_error} (percobaan {rule.attempts}/3)
							</div>
						{/if}
					</div>

					{#if isAdmin && !['revoked', 'expired'].includes(rule.state)}
						<div class="space-y-2 border-t border-border pt-3">
							<input
								type="text"
								class="clay-input font-mono text-xs"
								placeholder="Approval ID (diperlukan untuk pencabutan manual prod)"
								bind:value={revokeApprovalById[rule.id]}
							/>
							{#if confirmRevokeId === rule.id}
								<div class="flex gap-2">
									<button
										type="button"
										class="clay-button-primary flex-1 px-3 py-2 text-xs"
										disabled={busyRuleId === rule.id}
										onclick={() => revokeRule(rule)}
									>
										<span>Konfirmasi Cabut Izin</span>
									</button>
									<button
										type="button"
										class="clay-button-secondary px-3 py-2 text-xs"
										onclick={() => (confirmRevokeId = null)}
									>
										Batal
									</button>
								</div>
							{:else}
								<button
									type="button"
									class="clay-button-secondary w-full px-3 py-2 text-xs"
									onclick={() => (confirmRevokeId = rule.id)}
								>
									<Trash2 size={14} />
									<span>Cabut Akses</span>
								</button>
							{/if}
						</div>
					{/if}
				</article>
			{/each}
		</div>
	{/if}
</div>

<!-- Modal Custom TCP Lease -->
{#if modalOpen}
	<div
		use:portal
		class="fixed inset-0 z-50 flex items-center justify-center overflow-y-auto bg-black/50 p-4 backdrop-blur-sm"
		role="dialog"
		aria-modal="true"
		aria-labelledby="fw-lease-title"
	>
		<div class="clay-card my-auto w-full max-w-2xl space-y-4 p-6">
			<div class="flex items-center justify-between">
				<div class="flex items-center gap-2">
					<ShieldCheck size={18} class="text-primary" />
					<h2 id="fw-lease-title" class="font-display text-lg font-bold text-foreground">
						Buat Lease Firewall TCP
					</h2>
				</div>
				<button
					type="button"
					class="clay-button-secondary p-2"
					aria-label="Tutup modal firewall"
					onclick={() => (modalOpen = false)}
				>
					<X size={16} />
				</button>
			</div>

			<div class="status-warn flex items-start gap-2 rounded-2xl px-3.5 py-2.5 text-xs">
				<Lock size={14} class="mt-0.5 shrink-0" />
				<span>
					Hanya protokol TCP/IPv4. Port terproteksi (22, 80, 443, 3000, 8090) serta UDP ditolak, dan konflik port mengembalikan 409 Conflict.
				</span>
			</div>

			{#if formErr}
				<div class="status-danger rounded-2xl px-3 py-2 text-xs">{formErr}</div>
			{/if}

			<form onsubmit={submitCustomRule} class="space-y-4">
				<div class="space-y-1.5">
					<span class="text-sm font-medium text-foreground">Node Target (fw_lease_v1)</span>
					{#if nodeOptions.length === 0}
						<div class="status-warn rounded-2xl px-3 py-2 text-xs">
							Tidak ada node berkemampuan <code>fw_lease_v1</code>.
						</div>
					{:else}
						<ChoiceCards label="Node Target" options={nodeOptions} bind:value={formNodeId} columns="sm:grid-cols-2" />
					{/if}
				</div>

				<div class="grid gap-3 sm:grid-cols-2">
					<label class="block space-y-1 text-sm">
						<span class="font-medium text-foreground">Nama Aturan (opsional)</span>
						<input type="text" class="clay-input font-mono text-xs" bind:value={formRuleName} placeholder="temp_office_pg" />
					</label>
					<label class="block space-y-1 text-sm">
						<span class="font-medium text-foreground">Port TCP</span>
						<input type="number" min="1" max="65535" required class="clay-input font-mono text-xs" bind:value={formPort} />
					</label>
					<label class="block space-y-1 text-sm">
						<span class="font-medium text-foreground">Interface Jaringan</span>
						<input type="text" required class="clay-input font-mono text-xs" bind:value={formIface} />
					</label>
					<label class="block space-y-1 text-sm">
						<span class="font-medium text-foreground">IP Tujuan Node (IPv4)</span>
						<input type="text" required class="clay-input font-mono text-xs" bind:value={formDestIp} />
					</label>
				</div>

				<label class="block space-y-1 text-sm">
					<span class="font-medium text-foreground">Daftar IPv4/CIDR Sumber (pisahkan koma, 1–16)</span>
					<input
						type="text"
						required
						class="clay-input font-mono text-xs"
						bind:value={formSources}
						placeholder="203.0.113.10, 198.51.100.0/24"
					/>
				</label>

				<ChoiceCards label="Preset TTL" options={TTL_OPTIONS} bind:value={formTtlPreset} />

				<div class="grid gap-3 sm:grid-cols-2">
					<label class="block space-y-1 text-sm">
						<span class="font-medium text-foreground">TTL Detik (60–86400)</span>
						<input type="number" min="60" max="86400" required class="clay-input font-mono text-xs" bind:value={formTtlCustom} />
					</label>
					<label class="block space-y-1 text-sm">
						<span class="font-medium text-foreground">Approval ID (opsional prod)</span>
						<input type="text" class="clay-input font-mono text-xs" bind:value={formApprovalId} />
					</label>
				</div>

				<div class="flex justify-end gap-2 pt-2">
					<button type="button" class="clay-button-secondary" onclick={() => (modalOpen = false)}>
						Batal
					</button>
					<button type="submit" class="clay-button-primary" disabled={formBusy}>
						<span>{formBusy ? 'Menerapkan...' : 'Terapkan Lease TCP'}</span>
					</button>
				</div>
			</form>
		</div>
	</div>
{/if}

<StepUpModal
	bind:open={stepUpOpen}
	totpEnabled={data.totpEnabled}
	onVerified={async () => {
		const fn = pendingAfterStepUp;
		pendingAfterStepUp = null;
		await fn?.();
	}}
/>
