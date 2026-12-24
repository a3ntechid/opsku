<script lang="ts">
	import { onMount } from 'svelte';
	import {
		ShieldCheck,
		Activity,
		ClipboardList,
		RefreshCw,
		CheckCircle2,
		XCircle,
		Bell
	} from '@lucide/svelte';
	import {
		api,
		ApiError,
		type OperationSummary,
		type AuditLogSummary
	} from '#lib/api';
	import Approval, { type ActionRequestSummary } from '#lib/Approval.svelte';
	import ChoiceCards from '#lib/components/ChoiceCards.svelte';
	import StepUpModal from '#lib/components/StepUpModal.svelte';

	let { data } = $props();
	let isAdmin = $derived(data.user?.role === 'admin');
	let myActor = $derived(data.user ? `user:${data.user.id}` : '');

	let tab = $state<'inbox' | 'operations' | 'audit'>('inbox');
	let loading = $state(true);
	let errorMsg = $state('');
	let actionFilter = $state('');
	let auditNodeFilter = $state('');
	let opNodeFilter = $state('');
	let opStatusFilter = $state('');

	const OP_STATUS_OPTIONS = [
		{ value: '', label: 'Semua Status' },
		{ value: 'queued', label: 'Queued' },
		{ value: 'running', label: 'Running' },
		{ value: 'succeeded', label: 'Berhasil' },
		{ value: 'failed', label: 'Gagal' }
	];

	let requests = $state<ActionRequestSummary[]>([]);
	let operations = $state<OperationSummary[]>([]);
	let auditLogs = $state<AuditLogSummary[]>([]);

	let modalOpen = $state(false);
	let modalMode = $state<'approve' | 'reject'>('approve');
	let selectedReq = $state<ActionRequestSummary | null>(null);
	let stepUpOpen = $state(false);

	function formatUnix(ts: number | null): string {
		if (!ts) return '-';
		return new Date(ts * 1000).toLocaleString('id-ID');
	}

	function formatIso(ts: string | null): string {
		if (!ts) return '-';
		const d = new Date(ts);
		return Number.isNaN(d.getTime()) ? ts : d.toLocaleString('id-ID');
	}

	function statusClass(status: string): string {
		if (status === 'approved' || status === 'executed' || status === 'succeeded') {
			return 'status-ok';
		}
		if (status === 'rejected' || status === 'failed') {
			return 'status-danger';
		}
		if (status === 'awaiting_approval' || status === 'running' || status === 'expired') {
			return 'status-warn';
		}
		return 'bg-elevated text-muted-foreground';
	}

	async function loadAll() {
		loading = true;
		errorMsg = '';
		try {
			const auditParams = new URLSearchParams({ limit: '50' });
			if (actionFilter.trim()) auditParams.set('action', actionFilter.trim());
			if (auditNodeFilter.trim()) auditParams.set('node_id', auditNodeFilter.trim());
			const opParams = new URLSearchParams({ limit: '50' });
			if (opNodeFilter.trim()) opParams.set('node_id', opNodeFilter.trim());
			if (opStatusFilter.trim()) opParams.set('status', opStatusFilter.trim());

			const [reqRes, opRes, audRes] = await Promise.all([
				api<{ action_requests: ActionRequestSummary[] }>('/action-requests?limit=50'),
				api<{ operations: OperationSummary[] }>(`/operations?${opParams.toString()}`),
				api<{ audit_logs: AuditLogSummary[] }>(`/audit-logs?${auditParams.toString()}`)
			]);
			requests = reqRes.action_requests ?? [];
			operations = opRes.operations ?? [];
			auditLogs = audRes.audit_logs ?? [];
		} catch (e) {
			errorMsg = e instanceof ApiError ? e.message : 'Gagal memuat data audit dan persetujuan.';
		} finally {
			loading = false;
		}
	}

	function openModal(item: ActionRequestSummary, mode: 'approve' | 'reject') {
		selectedReq = item;
		modalMode = mode;
		modalOpen = true;
	}

	onMount(() => {
		void loadAll();
	});
</script>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-3">
		<div>
			<h1 class="font-display text-2xl font-bold text-foreground">Persetujuan &amp; Audit</h1>
			<p class="text-sm text-muted-foreground">
				Tinjau permintaan aksi produksi, riwayat operasi, dan jejak audit sistem.
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-2">
			{#if isAdmin}
				<a href="/opsku/alerts" class="clay-button-secondary">
					<Bell size={16} />
					<span>Aturan Alert</span>
				</a>
			{/if}
			<button type="button" class="clay-button-secondary" onclick={loadAll} disabled={loading}>
				<RefreshCw size={16} class={loading ? 'animate-spin' : ''} />
				<span>Muat Ulang</span>
			</button>
		</div>
	</div>

	<div class="flex flex-wrap gap-2" role="tablist" aria-label="Kategori audit">
		<button
			type="button"
			role="tab"
			aria-selected={tab === 'inbox'}
			class="min-h-[44px] inline-flex items-center gap-2 rounded-2xl px-4 py-2 text-sm font-semibold transition {tab === 'inbox'
				? 'bg-elevated text-primary ring-2 ring-primary'
				: 'bg-card text-foreground border border-border'}"
			onclick={() => (tab = 'inbox')}
		>
			<ShieldCheck size={16} />
			<span>Kotak Persetujuan</span>
			<span class="rounded-full bg-card px-2 py-0.5 text-xs font-mono tabular-nums text-muted-foreground">
				{requests.filter((r) => r.status === 'awaiting_approval').length}
			</span>
		</button>

		<button
			type="button"
			role="tab"
			aria-selected={tab === 'operations'}
			class="min-h-[44px] inline-flex items-center gap-2 rounded-2xl px-4 py-2 text-sm font-semibold transition {tab === 'operations'
				? 'bg-elevated text-primary ring-2 ring-primary'
				: 'bg-card text-foreground border border-border'}"
			onclick={() => (tab = 'operations')}
		>
			<Activity size={16} />
			<span>Operasi</span>
		</button>

		<button
			type="button"
			role="tab"
			aria-selected={tab === 'audit'}
			class="min-h-[44px] inline-flex items-center gap-2 rounded-2xl px-4 py-2 text-sm font-semibold transition {tab === 'audit'
				? 'bg-elevated text-primary ring-2 ring-primary'
				: 'bg-card text-foreground border border-border'}"
			onclick={() => (tab = 'audit')}
		>
			<ClipboardList size={16} />
			<span>Audit Log</span>
		</button>
	</div>

	{#if errorMsg}
		<div class="status-danger rounded-2xl px-4 py-3 text-sm" role="alert">
			{errorMsg}
		</div>
	{/if}

	{#if loading}
		<div class="clay-card p-6 text-sm text-muted-foreground">Memuat data...</div>
	{:else if tab === 'inbox'}
		{#if requests.length === 0}
			<div class="clay-card p-6 text-center text-sm text-muted-foreground">
				Belum ada permintaan persetujuan produksi.
			</div>
		{:else}
			<div class="grid gap-4">
				{#each requests as req (req.id)}
					{@const isSelf = req.requester_actor === myActor}
					<article class="clay-card space-y-3 p-5">
						<div class="flex flex-wrap items-start justify-between gap-2">
							<div class="space-y-1">
								<div class="flex flex-wrap items-center gap-2">
									<span class="font-mono text-sm font-bold text-foreground">
										{req.action_scope}
									</span>
									<span class="rounded-full px-2.5 py-0.5 text-xs font-semibold uppercase {statusClass(req.status)}">
										{req.status}
									</span>
								</div>
								<div class="text-xs text-muted-foreground">
									Target:
									<span class="font-mono font-semibold text-foreground">{req.resource_id}</span>
									{#if req.node_name}
										<span>· {req.node_name} ({req.node_env ?? '-'})</span>
									{/if}
									<span>· rev {req.target_revision}</span>
								</div>
							</div>
							<div class="text-right text-xs text-muted-foreground">
								<div>Diajukan: {formatUnix(req.created_at)}</div>
								<div>Kedaluwarsa: {formatUnix(req.expires_at)}</div>
							</div>
						</div>

						<div class="clay-card-elevated space-y-1 p-3 text-xs">
							<div>
								<span class="text-muted-foreground">Pengusul:</span>
								<span class="font-mono text-foreground">{req.requester_actor}</span>
							</div>
							<div>
								<span class="text-muted-foreground">Alasan:</span>
								<span class="text-foreground">{req.reason}</span>
							</div>
							<div>
								<span class="text-muted-foreground">Hash Parameter:</span>
								<span class="break-all font-mono tabular-nums text-foreground">
									{req.params_hash.slice(0, 24)}...
								</span>
							</div>
							{#if req.issued_by_actor}
								<div>
									<span class="text-muted-foreground">Disetujui oleh:</span>
									<span class="font-mono text-foreground">{req.issued_by_actor}</span>
									{#if req.approval_reason}
										<span class="text-muted-foreground"> ({req.approval_reason})</span>
									{/if}
								</div>
							{/if}
							{#if req.rejected_by_actor}
								<div>
									<span class="text-muted-foreground">Ditolak oleh:</span>
									<span class="font-mono text-foreground">{req.rejected_by_actor}</span>
									{#if req.rejected_reason}
										<span class="text-muted-foreground"> ({req.rejected_reason})</span>
									{/if}
								</div>
							{/if}
						</div>

						{#if req.status === 'awaiting_approval' && isAdmin}
							<div class="flex flex-wrap items-center justify-end gap-2">
								{#if isSelf}
									<span class="text-xs font-medium text-muted-foreground">
										Tidak dapat menyetujui permintaan sendiri.
									</span>
								{/if}
								<button
									type="button"
									class="clay-button-secondary"
									onclick={() => openModal(req, 'reject')}
								>
									<XCircle size={16} />
									<span>Tolak</span>
								</button>
								<button
									type="button"
									class="clay-button-primary"
									disabled={isSelf}
									onclick={() => openModal(req, 'approve')}
								>
									<CheckCircle2 size={16} />
									<span>Setujui</span>
								</button>
							</div>
						{/if}
					</article>
				{/each}
			</div>
		{/if}
	{:else if tab === 'operations'}
		<div class="clay-card space-y-3 p-4">
			<ChoiceCards
				label="Filter Status Operasi"
				options={OP_STATUS_OPTIONS}
				bind:value={opStatusFilter}
				columns="sm:grid-cols-5"
			/>
			<form
				onsubmit={(e) => {
					e.preventDefault();
					void loadAll();
				}}
				class="flex flex-wrap items-end gap-2"
			>
				<label class="min-w-[220px] flex-1 space-y-1">
					<span class="text-xs font-semibold text-muted-foreground">Filter Node ID</span>
					<input
						type="text"
						class="clay-input font-mono text-sm"
						bind:value={opNodeFilter}
						placeholder="UUID node (opsional)"
					/>
				</label>
				<button type="submit" class="clay-button-secondary">Terapkan Filter</button>
				{#if opNodeFilter || opStatusFilter}
					<button
						type="button"
						class="clay-button-secondary"
						onclick={() => {
							opNodeFilter = '';
							opStatusFilter = '';
							void loadAll();
						}}
					>
						Reset
					</button>
				{/if}
			</form>
		</div>

		{#if operations.length === 0}
			<div class="clay-card p-6 text-center text-sm text-muted-foreground">
				Belum ada riwayat operasi tercatat.
			</div>
		{:else}
			<div class="grid gap-3">
				{#each operations as op (op.id)}
					<article class="clay-card flex flex-col gap-2 p-4 lg:flex-row lg:items-center lg:justify-between">
						<div class="min-w-0 space-y-1">
							<div class="flex flex-wrap items-center gap-2">
								<span class="font-mono text-sm font-bold text-foreground">{op.method}</span>
								<span class="rounded-full px-2.5 py-0.5 text-xs font-semibold uppercase {statusClass(op.status)}">
									{op.status}
								</span>
								{#if op.dry_run}
									<span class="rounded-full bg-elevated px-2 py-0.5 text-xs font-semibold text-muted-foreground">
										DRY RUN
									</span>
								{/if}
							</div>
							<div class="text-xs text-muted-foreground">
								Aktor: <span class="font-mono text-foreground">{op.actor}</span>
								<span> · Node: </span>
								<span class="font-mono text-foreground">{op.node_id.slice(0, 8)}</span>
								{#if op.approval_id}
									<span> · Grant: </span>
									<span class="font-mono text-foreground">{op.approval_id.slice(0, 8)}</span>
								{/if}
							</div>
						</div>
						<div class="text-xs text-muted-foreground lg:text-right">
							<div>{formatIso(op.created_at)}</div>
							<div class="font-mono tabular-nums">key: {op.idempotency_key.slice(0, 18)}</div>
						</div>
					</article>
				{/each}
			</div>
		{/if}
	{:else}
		<form
			onsubmit={(e) => {
				e.preventDefault();
				void loadAll();
			}}
			class="flex flex-wrap items-end gap-2"
		>
			<label class="min-w-[200px] flex-1 space-y-1">
				<span class="text-xs font-semibold text-muted-foreground">Filter Aksi</span>
				<input
					type="text"
					class="clay-input font-mono text-sm"
					bind:value={actionFilter}
					placeholder="Contoh: approval.issue"
				/>
			</label>
			<label class="min-w-[200px] flex-1 space-y-1">
				<span class="text-xs font-semibold text-muted-foreground">Filter Node ID</span>
				<input
					type="text"
					class="clay-input font-mono text-sm"
					bind:value={auditNodeFilter}
					placeholder="UUID node (opsional)"
				/>
			</label>
			<button type="submit" class="clay-button-secondary">Terapkan Filter</button>
			{#if actionFilter || auditNodeFilter}
				<button
					type="button"
					class="clay-button-secondary"
					onclick={() => {
						actionFilter = '';
						auditNodeFilter = '';
						void loadAll();
					}}
				>
					Reset
				</button>
			{/if}
		</form>

		{#if auditLogs.length === 0}
			<div class="clay-card p-6 text-center text-sm text-muted-foreground">
				Belum ada catatan audit log sesuai filter.
			</div>
		{:else}
			<div class="grid gap-3">
				{#each auditLogs as entry (entry.id)}
					<article class="clay-card space-y-1.5 p-4">
						<div class="flex flex-wrap items-center justify-between gap-2">
							<span class="font-mono text-sm font-bold text-foreground">{entry.action}</span>
							<span class="text-xs tabular-nums text-muted-foreground">
								{formatIso(entry.created_at)}
							</span>
						</div>
						<div class="text-xs text-muted-foreground">
							Aktor: <span class="font-mono text-foreground">{entry.actor}</span>
							{#if entry.node_id}
								<span> · Node: </span>
								<span class="font-mono text-foreground">{entry.node_id.slice(0, 8)}</span>
							{/if}
						</div>
						{#if Object.keys(entry.metadata ?? {}).length > 0}
							<pre class="overflow-x-auto rounded-xl bg-elevated p-2.5 font-mono text-xs text-foreground">{JSON.stringify(entry.metadata, null, 2)}</pre>
						{/if}
					</article>
				{/each}
			</div>
		{/if}
	{/if}
</div>

<Approval
	bind:open={modalOpen}
	mode={modalMode}
	requestItem={selectedReq}
	onDone={loadAll}
	onNeedStepUp={() => (stepUpOpen = true)}
/>

<StepUpModal bind:open={stepUpOpen} totpEnabled={data.totpEnabled ?? false} />
