<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import {
		Globe,
		Plus,
		RefreshCw,
		Trash2,
		ShieldAlert,
		CheckCircle2,
		X,
		Lock,
		AlertTriangle,
		Cloud
	} from '@lucide/svelte';
	import {
		api,
		ApiError,
		setCsrfToken,
		type AuthMeResponse,
		type EdgeDomainSummary,
		type StackSummary
	} from '$lib/api';
	import ChoiceCards from '$lib/components/ChoiceCards.svelte';
	import StepUpModal from '$lib/components/StepUpModal.svelte';

	let { data } = $props();
	let isAdmin = $derived(data.user?.role === 'admin');

	let domains = $state<EdgeDomainSummary[]>([]);
	let stacks = $state<StackSummary[]>([]);
	let loading = $state(true);
	let syncing = $state(false);
	let err = $state('');
	let notice = $state('');

	let stepUpOpen = $state(false);
	let pendingAfterStepUp: (() => void | Promise<void>) | null = null;

	// Create domain modal
	let modalOpen = $state(false);
	let formStackId = $state('');
	let formHostname = $state('');
	let formPort = $state(8080);
	let formProvider = $state<'caddy' | 'cloudflare_local' | 'cloudflare_remote'>('caddy');
	let formTunnelId = $state('');
	let formCfAccountId = $state('');
	let formCfToken = $state('');
	let formApprovalId = $state('');
	let formBusy = $state(false);
	let formErr = $state('');

	// Per-row action state
	let busyDomainId = $state<string | null>(null);
	let confirmDeleteId = $state<string | null>(null);
	let approvalOverrideById = $state<Record<string, string>>({});
	let timer: ReturnType<typeof setInterval> | null = null;

	const PROVIDER_OPTIONS = [
		{ value: 'caddy', label: 'Caddy Lokal', description: 'Validasi kandidat + reload atomik' },
		{ value: 'cloudflare_local', label: 'Cloudflared Lokal', description: 'Validasi ingress lokal + revert' },
		{ value: 'cloudflare_remote', label: 'CF Tunnel Remote', description: 'Adapter API terpisah & token terenkripsi' }
	];

	let stackOptions = $derived(
		stacks.map((s) => ({
			value: s.id,
			label: s.name,
			description: `${s.env} · ${s.node_name ?? s.node_id.slice(0, 8)} · ${s.status}`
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

	function fmtTime(sec: number | null): string {
		if (!sec) return '—';
		return new Date(sec * 1000).toLocaleString('id-ID', {
			dateStyle: 'medium',
			timeStyle: 'short'
		});
	}

	function statePillClass(state: string): string {
		if (state === 'active') return 'status-ok';
		if (state === 'syncing' || state === 'pending' || state === 'unapplied') {
			return 'bg-elevated text-foreground';
		}
		if (state === 'deleting' || state === 'unsupported') return 'status-warn';
		return 'status-danger';
	}

	async function loadAll(quiet = false) {
		if (syncing) return;
		syncing = true;
		if (!quiet) loading = true;
		err = '';
		try {
			const [domRes, stkRes] = await Promise.all([
				api<{ domains: EdgeDomainSummary[] }>('/domains'),
				api<{ stacks: StackSummary[] }>('/stacks')
			]);
			domains = domRes.domains ?? [];
			stacks = stkRes.stacks ?? [];
		} catch (e) {
			err = e instanceof ApiError ? e.message : 'Gagal memuat daftar domain & edge routes.';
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
			// handled by session guard
		}
		await loadAll();
		timer = setInterval(() => {
			if (document.visibilityState === 'visible') {
				void loadAll(true);
			}
		}, 10_000);
	});

	onDestroy(() => {
		if (timer) clearInterval(timer);
	});

	function openCreateModal() {
		formStackId = stacks[0]?.id ?? '';
		formHostname = '';
		formPort = 8080;
		formProvider = 'caddy';
		formTunnelId = '';
		formCfAccountId = '';
		formCfToken = '';
		formApprovalId = '';
		formErr = '';
		modalOpen = true;
	}

	async function submitDomain(e: SubmitEvent) {
		e.preventDefault();
		if (formBusy) return;
		formErr = '';
		if (!formStackId) {
			formErr = 'Pilih stack target terverifikasi terlebih dahulu.';
			return;
		}
		formBusy = true;
		try {
			const payload: Record<string, unknown> = {
				stack_id: formStackId,
				hostname: formHostname.trim(),
				target_port: Number(formPort),
				provider: formProvider,
				approval_id: formApprovalId.trim() || undefined
			};
			if (formProvider === 'cloudflare_local' || formProvider === 'cloudflare_remote') {
				payload.tunnel_id = formTunnelId.trim() || undefined;
			}
			if (formProvider === 'cloudflare_remote') {
				payload.cf_account_id = formCfAccountId.trim();
				payload.cf_api_token = formCfToken.trim();
			}
			await api('/domains', {
				method: 'POST',
				body: JSON.stringify(payload)
			});
			formCfToken = '';
			modalOpen = false;
			notice = `Domain ${formHostname.trim()} berhasil didaftarkan. Klik Sync Route untuk menerapkan ke edge.`;
			await loadAll();
		} catch (e) {
			if (e instanceof ApiError && e.code === 'STEP_UP_REQUIRED') {
				pendingAfterStepUp = () => {
					modalOpen = true;
				};
				stepUpOpen = true;
				return;
			}
			formErr = e instanceof ApiError ? e.message : 'Gagal mendaftarkan edge domain.';
		} finally {
			formBusy = false;
		}
	}

	async function syncRoute(dom: EdgeDomainSummary) {
		if (busyDomainId) return;
		busyDomainId = dom.id;
		err = '';
		notice = '';
		try {
			const appr = approvalOverrideById[dom.id]?.trim() || undefined;
			const res = await api<{
				status?: string;
				request_id?: string;
				observed_state?: string;
				last_error?: string;
			}>(`/domains/${encodeURIComponent(dom.id)}/sync`, {
				method: 'POST',
				body: JSON.stringify({ approval_id: appr })
			});
			if (res.status === 'awaiting_approval' && res.request_id) {
				notice = `Sync produksi pada ${dom.hostname} menunggu approval (${res.request_id}).`;
			} else {
				notice = `Route ${dom.hostname} tersinkronisasi (${res.observed_state ?? 'active'}).`;
			}
			await loadAll(true);
		} catch (e) {
			if (e instanceof ApiError && e.code === 'STEP_UP_REQUIRED') {
				pendingAfterStepUp = () => syncRoute(dom);
				stepUpOpen = true;
				return;
			}
			err = e instanceof ApiError ? e.message : 'Gagal melakukan sinkronisasi edge route.';
			await loadAll(true);
		} finally {
			busyDomainId = null;
		}
	}

	async function deleteRoute(dom: EdgeDomainSummary) {
		if (busyDomainId) return;
		busyDomainId = dom.id;
		err = '';
		notice = '';
		try {
			const appr = approvalOverrideById[dom.id]?.trim() || undefined;
			await api(`/domains/${encodeURIComponent(dom.id)}`, {
				method: 'DELETE',
				body: appr ? JSON.stringify({ approval_id: appr }) : undefined
			});
			confirmDeleteId = null;
			notice = `Route ${dom.hostname} dikonfirmasi terhapus dari edge.`;
			await loadAll(true);
		} catch (e) {
			if (e instanceof ApiError && e.code === 'STEP_UP_REQUIRED') {
				pendingAfterStepUp = () => deleteRoute(dom);
				stepUpOpen = true;
				return;
			}
			confirmDeleteId = null;
			err =
				e instanceof ApiError
					? e.message
					: 'Penghapusan route belum terkonfirmasi; tombstone dipertahankan.';
			await loadAll(true);
		} finally {
			busyDomainId = null;
		}
	}
</script>

<svelte:head>
	<title>Edge Domains &amp; Tunnels — OpsKu</title>
</svelte:head>

<svelte:window onkeydown={onKeydown} />

<div class="space-y-6">
	<div class="flex flex-wrap items-start justify-between gap-4">
		<div>
			<h1 class="font-display text-2xl font-bold text-foreground sm:text-3xl">
				Edge Domains &amp; Tunnels
			</h1>
			<p class="text-sm text-muted-foreground">
				Petakan hostname terverifikasi ke stack &amp; port lokal melalui Caddy atau Cloudflare Tunnel (host kontrol busyratech.web.id dicadangkan).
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
					<span>Tambah Domain</span>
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

	{#if loading}
		<div class="clay-card p-6 text-sm text-muted-foreground">Memuat daftar edge domain...</div>
	{:else if domains.length === 0}
		<div class="clay-card space-y-3 p-8 text-center">
			<Globe size={28} class="mx-auto text-muted-foreground" />
			<div class="font-display text-base font-semibold text-foreground">
				Belum Ada Edge Domain Terdaftar
			</div>
			<p class="mx-auto max-w-md text-sm text-muted-foreground">
				Hubungkan domain aplikasi Anda ke stack aktif dengan validasi kandidat dan pemantauan state edge otomatis.
			</p>
		</div>
	{:else}
		<div class="grid gap-4 md:grid-cols-2">
			{#each domains as dom (dom.id)}
				<article class="clay-card flex flex-col justify-between gap-4 p-5">
					<div class="space-y-2.5">
						<div class="flex flex-wrap items-center justify-between gap-2">
							<div class="flex items-center gap-2">
								<Globe size={16} class="text-primary" />
								<span class="font-mono text-sm font-bold text-foreground">{dom.hostname}</span>
							</div>
							<div class="flex items-center gap-1.5">
								<span class="rounded-full bg-elevated px-2.5 py-0.5 font-mono text-xs text-muted-foreground">
									{dom.provider}
								</span>
								<span
									class="rounded-full px-2.5 py-0.5 text-xs font-semibold {statePillClass(
										dom.observed_state
									)}"
								>
									{dom.observed_state}
								</span>
							</div>
						</div>

						<div class="grid grid-cols-2 gap-2 rounded-2xl bg-elevated px-3.5 py-2.5 text-xs">
							<div>
								<div class="text-muted-foreground">Stack · Node</div>
								<div class="font-semibold text-foreground">{dom.stack_name} · {dom.node_name}</div>
							</div>
							<div>
								<div class="text-muted-foreground">Target Upstream</div>
								<div class="font-mono font-semibold text-foreground">127.0.0.1:{dom.target_port}</div>
							</div>
							<div>
								<div class="text-muted-foreground">Desired · Rev</div>
								<div class="font-mono text-foreground">{dom.desired_state} · v{dom.revision}</div>
							</div>
							<div>
								<div class="text-muted-foreground">Sync Terakhir</div>
								<div class="text-foreground">{fmtTime(dom.last_synced_at)}</div>
							</div>
						</div>

						{#if dom.desired_state === 'deleting'}
							<div class="status-warn flex items-start gap-2 rounded-2xl px-3 py-2 text-xs">
								<AlertTriangle size={14} class="mt-0.5 shrink-0" />
								<span>
									Menunggu konfirmasi penghapusan dari provider edge; hostname tetap dikunci hingga terkonfirmasi bersih.
								</span>
							</div>
						{/if}

						{#if dom.last_error}
							<div class="status-danger rounded-2xl px-3 py-2 text-xs">
								{dom.last_error}
							</div>
						{/if}
					</div>

					{#if isAdmin}
						<div class="space-y-2 border-t border-border pt-3">
							<input
								type="text"
								class="clay-input font-mono text-xs"
								placeholder="Approval ID (opsional khusus node prod)"
								bind:value={approvalOverrideById[dom.id]}
							/>
							<div class="flex flex-wrap gap-2">
								{#if dom.desired_state !== 'deleting'}
									<button
										type="button"
										class="clay-button-primary flex-1 px-3 py-2 text-xs"
										disabled={busyDomainId === dom.id}
										onclick={() => syncRoute(dom)}
									>
										<Cloud size={14} />
										<span>{busyDomainId === dom.id ? 'Menyinkronkan...' : 'Sync Route'}</span>
									</button>
								{/if}

								{#if confirmDeleteId === dom.id}
									<button
										type="button"
										class="clay-button-primary flex-1 px-3 py-2 text-xs"
										disabled={busyDomainId === dom.id}
										onclick={() => deleteRoute(dom)}
									>
										<span>Konfirmasi Hapus</span>
									</button>
									<button
										type="button"
										class="clay-button-secondary px-3 py-2 text-xs"
										onclick={() => (confirmDeleteId = null)}
									>
										Batal
									</button>
								{:else}
									<button
										type="button"
										class="clay-button-secondary px-3 py-2 text-xs"
										onclick={() => (confirmDeleteId = dom.id)}
									>
										<Trash2 size={14} />
										<span>Hapus</span>
									</button>
								{/if}
							</div>
						</div>
					{/if}
				</article>
			{/each}
		</div>
	{/if}
</div>

<!-- Modal Tambah Domain -->
{#if modalOpen}
	<div
		use:portal
		class="fixed inset-0 z-50 flex items-center justify-center overflow-y-auto bg-black/50 p-4 backdrop-blur-sm"
		role="dialog"
		aria-modal="true"
		aria-labelledby="add-domain-title"
	>
		<div class="clay-card my-auto w-full max-w-2xl space-y-4 p-6">
			<div class="flex items-center justify-between">
				<div class="flex items-center gap-2">
					<Globe size={18} class="text-primary" />
					<h2 id="add-domain-title" class="font-display text-lg font-bold text-foreground">
						Daftarkan Edge Domain
					</h2>
				</div>
				<button
					type="button"
					class="clay-button-secondary p-2"
					aria-label="Tutup modal domain"
					onclick={() => (modalOpen = false)}
				>
					<X size={16} />
				</button>
			</div>

			<div class="status-warn flex items-start gap-2 rounded-2xl px-3.5 py-2.5 text-xs">
				<Lock size={14} class="mt-0.5 shrink-0" />
				<span>
					Domain <code>busyratech.web.id</code> beserta subdomain infrastruktur/docs dicadangkan dan ditolak dengan 403 Forbidden.
				</span>
			</div>

			{#if formErr}
				<div class="status-danger rounded-2xl px-3 py-2 text-xs">{formErr}</div>
			{/if}

			<form onsubmit={submitDomain} class="space-y-4">
				<div class="space-y-1.5">
					<span class="text-sm font-medium text-foreground">Stack Target Terverifikasi</span>
					{#if stackOptions.length === 0}
						<div class="status-warn rounded-2xl px-3 py-2 text-xs">
							Belum ada stack tersedia. Buat stack di menu Projects terlebih dahulu.
						</div>
					{:else}
						<ChoiceCards label="Stack Target" options={stackOptions} bind:value={formStackId} columns="sm:grid-cols-2" />
					{/if}
				</div>

				<div class="space-y-1.5">
					<span class="text-sm font-medium text-foreground">Provider Edge</span>
					<ChoiceCards label="Provider Edge" options={PROVIDER_OPTIONS} bind:value={formProvider} />
				</div>

				<div class="grid gap-3 sm:grid-cols-2">
					<label class="block space-y-1 text-sm">
						<span class="font-medium text-foreground">Hostname Publik</span>
						<input
							type="text"
							required
							class="clay-input font-mono text-xs"
							bind:value={formHostname}
							placeholder="app.example.com"
						/>
					</label>
					<label class="block space-y-1 text-sm">
						<span class="font-medium text-foreground">Port Target Stack</span>
						<input
							type="number"
							min="1"
							max="65535"
							required
							class="clay-input font-mono text-xs"
							bind:value={formPort}
						/>
					</label>
				</div>

				{#if formProvider === 'cloudflare_local' || formProvider === 'cloudflare_remote'}
					<div class="grid gap-3 sm:grid-cols-2">
						<label class="block space-y-1 text-sm">
							<span class="font-medium text-foreground">Tunnel ID</span>
							<input
								type="text"
								required={formProvider === 'cloudflare_remote'}
								class="clay-input font-mono text-xs"
								bind:value={formTunnelId}
								placeholder="tun-uuid-atau-nama"
							/>
						</label>
						{#if formProvider === 'cloudflare_remote'}
							<label class="block space-y-1 text-sm">
								<span class="font-medium text-foreground">CF Account ID</span>
								<input
									type="text"
									required
									class="clay-input font-mono text-xs"
									bind:value={formCfAccountId}
								/>
							</label>
							<label class="block space-y-1 text-sm sm:col-span-2">
								<span class="font-medium text-foreground">Scoped CF API Token (dienkripsi Core Vault)</span>
								<input
									type="password"
									required
									class="clay-input font-mono text-xs"
									bind:value={formCfToken}
								/>
							</label>
						{/if}
					</div>
				{/if}

				<label class="block space-y-1 text-sm">
					<span class="font-medium text-foreground">Approval ID (opsional khusus node prod)</span>
					<input type="text" class="clay-input font-mono text-xs" bind:value={formApprovalId} />
				</label>

				<div class="flex justify-end gap-2 pt-2">
					<button type="button" class="clay-button-secondary" onclick={() => (modalOpen = false)}>
						Batal
					</button>
					<button type="submit" class="clay-button-primary" disabled={formBusy}>
						<span>{formBusy ? 'Menyimpan...' : 'Daftarkan Domain'}</span>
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
