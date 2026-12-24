<script lang="ts">
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import {
		ArrowLeft,
		RefreshCw,
		KeyRound,
		Copy,
		Check,
		Trash2,
		ShieldAlert,
		History,
		Lock,
		Webhook,
		X,
		Play,
		RotateCcw,
		Eye,
		Download,
		Square,
		Power,
		Terminal
	} from '@lucide/svelte';
	import {
		api,
		ApiError,
		setCsrfToken,
		type AuthMeResponse,
		type DryRunDeployResponse,
		type RotateWebhookResponse,
		type StackDeployActionResponse,
		type StackDetailResponse
	} from '#lib/api';
	import { formatUnixDateTime } from '#lib/format';
	import StackEditor from '#lib/StackEditor.svelte';
	import DeploymentLog from '#lib/DeploymentLog.svelte';
	import Approval, { type ActionRequestSummary } from '#lib/Approval.svelte';
	import StepUpModal from '#lib/components/StepUpModal.svelte';

	let { data } = $props();
	let stackId = $derived(page.params.id ?? '');
	let role = $derived(data.user?.role ?? 'viewer');
	let isAdmin = $derived(role === 'admin');
	let canRunOps = $derived(role === 'operator' || role === 'admin');

	let stack = $state<StackDetailResponse | null>(null);
	let loading = $state(true);
	let refreshing = $state(false);
	let notFound = $state(false);
	let err = $state('');
	let notice = $state('');

	let stepUpOpen = $state(false);
	let pendingAfterStepUp: (() => void | Promise<void>) | null = null;

	// Rotate webhook confirmation + one-time reveal
	let rotateConfirmOpen = $state(false);
	let rotateBusy = $state(false);
	let rotatedSecret = $state<RotateWebhookResponse | null>(null);
	let copiedTag = $state('');

	// Delete stack confirmation modal
	let deleteConfirmOpen = $state(false);
	let deleteTyped = $state('');
	let deleteBusy = $state(false);

	// T8 Deploy, Dry-run, Safe Pull, Rollback, DeploymentLog & Prod Approval
	let opBusy = $state(false);
	let dryRunResult = $state<DryRunDeployResponse | null>(null);
	let rollbackConfirmOpen = $state(false);
	let logOpen = $state(false);
	let activeDeploymentId = $state<string | null>(null);
	let approvalModalOpen = $state(false);
	let approvalMode = $state<'approve' | 'reject'>('approve');
	let approvalReqItem = $state<ActionRequestSummary | null>(null);

	let canEdit = $derived.by(() => {
		if (!stack) return false;
		if (stack.env === 'prod') return role === 'admin';
		return role === 'operator' || role === 'admin';
	});

	function portal(node: HTMLElement) {
		document.body.appendChild(node);
		return {
			destroy() {
				node.remove();
			}
		};
	}

	function envBadgeCls(env: string): string {
		if (env === 'prod') return 'status-danger';
		if (env === 'staging') return 'status-warn';
		return 'status-ok';
	}

	async function loadStack(manual = false) {
		if (!stackId) return;
		if (manual) refreshing = true;
		err = '';
		try {
			stack = await api<StackDetailResponse>(`/stacks/${encodeURIComponent(stackId)}`);
			notFound = false;
		} catch (e) {
			if (e instanceof ApiError && e.status === 404) {
				notFound = true;
				stack = null;
			} else {
				err = e instanceof ApiError ? e.message : 'Gagal memuat detail stack.';
			}
		} finally {
			loading = false;
			refreshing = false;
		}
	}

	onMount(() => {
		void loadStack();
	});

	function requireStepUp(retryFn: () => Promise<void>) {
		pendingAfterStepUp = retryFn;
		stepUpOpen = true;
	}

	async function onStepUpVerified() {
		try {
			const me = await api<AuthMeResponse>('/auth/me');
			setCsrfToken(me.csrf);
		} catch {
			// retry handler validates session
		}
		const fn = pendingAfterStepUp;
		pendingAfterStepUp = null;
		if (fn) await fn();
	}

	async function executeRotateWebhook() {
		if (!stack || rotateBusy) return;
		rotateBusy = true;
		err = '';
		try {
			const res = await api<RotateWebhookResponse>(
				`/stacks/${encodeURIComponent(stack.id)}/rotate-webhook`,
				{ method: 'POST' }
			);
			rotateConfirmOpen = false;
			rotatedSecret = res;
			notice = `Secret webhook diputar ke key versi v${res.webhook_key_version}.`;
			await loadStack();
		} catch (e) {
			if (e instanceof ApiError && e.code === 'STEP_UP_REQUIRED') {
				rotateConfirmOpen = false;
				requireStepUp(executeRotateWebhook);
				return;
			}
			err = e instanceof ApiError ? e.message : 'Gagal memutar secret webhook.';
		} finally {
			rotateBusy = false;
		}
	}

	async function executeDeleteStack() {
		if (!stack || deleteBusy) return;
		if (deleteTyped.trim() !== stack.name) {
			err = `Ketik nama stack '${stack.name}' untuk konfirmasi penghapusan.`;
			return;
		}
		deleteBusy = true;
		err = '';
		try {
			await api(`/stacks/${encodeURIComponent(stack.id)}`, { method: 'DELETE' });
			deleteConfirmOpen = false;
			await goto('/opsku/projects');
		} catch (e) {
			if (e instanceof ApiError && e.code === 'STEP_UP_REQUIRED') {
				deleteConfirmOpen = false;
				requireStepUp(executeDeleteStack);
				return;
			}
			err = e instanceof ApiError ? e.message : 'Gagal menghapus stack.';
		} finally {
			deleteBusy = false;
		}
	}

	function depStatusCls(st: string): string {
		if (st === 'succeeded' || st === 'running') return 'status-ok';
		if (st === 'failed' || st === 'degraded') return 'status-danger';
		return 'status-warn';
	}

	function nextIdemKey(prefix: string): string {
		const rand =
			typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
				? crypto.randomUUID()
				: `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
		return `${prefix}-${rand}`;
	}

	async function runDryRunDiff() {
		if (!stack || opBusy) return;
		opBusy = true;
		err = '';
		notice = '';
		try {
			dryRunResult = await api<DryRunDeployResponse>(
				`/stacks/${encodeURIComponent(stack.id)}/deploy`,
				{
					method: 'POST',
					body: JSON.stringify({ dry_run: true })
				}
			);
			notice = `Dry-run revisi r${dryRunResult.revision_no} tervalidasi tanpa perubahan container.`;
		} catch (e) {
			err = e instanceof ApiError ? e.message : 'Gagal menjalankan dry-run preview.';
		} finally {
			opBusy = false;
		}
	}

	async function triggerDeploy() {
		if (!stack || opBusy) return;
		opBusy = true;
		err = '';
		notice = '';
		const idem = nextIdemKey('deploy');
		try {
			const res = await api<StackDeployActionResponse>(
				`/stacks/${encodeURIComponent(stack.id)}/deploy`,
				{
					method: 'POST',
					body: JSON.stringify({ idempotency_key: idem })
				}
			);
			notice =
				res.status === 'awaiting_approval'
					? 'Proposal deployment produksi dibuat. Reviewer admin kedua diperlukan untuk menyetujui.'
					: `Deployment r${res.revision_no} diantrekan (${res.status}).`;
			activeDeploymentId = res.deployment_id;
			logOpen = true;
			await loadStack();
		} catch (e) {
			if (e instanceof ApiError && e.code === 'STEP_UP_REQUIRED') {
				requireStepUp(triggerDeploy);
				return;
			}
			err = e instanceof ApiError ? e.message : 'Gagal memicu deployment.';
		} finally {
			opBusy = false;
		}
	}

	async function triggerAction(action: 'start' | 'stop' | 'restart' | 'down' | 'pull') {
		if (!stack || opBusy) return;
		opBusy = true;
		err = '';
		notice = '';
		const idem = nextIdemKey(action);
		try {
			const res = await api<StackDeployActionResponse>(
				`/stacks/${encodeURIComponent(stack.id)}/action`,
				{
					method: 'POST',
					body: JSON.stringify({ action, idempotency_key: idem })
				}
			);
			notice =
				res.status === 'awaiting_approval'
					? `Proposal ${action} produksi menunggu persetujuan admin kedua.`
					: `Aksi ${action} diantrekan.`;
			activeDeploymentId = res.deployment_id;
			logOpen = true;
			await loadStack();
		} catch (e) {
			if (e instanceof ApiError && e.code === 'STEP_UP_REQUIRED') {
				requireStepUp(() => triggerAction(action));
				return;
			}
			err = e instanceof ApiError ? e.message : `Gagal menjalankan aksi ${action}.`;
		} finally {
			opBusy = false;
		}
	}

	async function executeRollback() {
		if (!stack || opBusy) return;
		opBusy = true;
		err = '';
		notice = '';
		const idem = nextIdemKey('rollback');
		try {
			const res = await api<StackDeployActionResponse>(
				`/stacks/${encodeURIComponent(stack.id)}/rollback`,
				{
					method: 'POST',
					body: JSON.stringify({
						revision_id: stack.last_good_revision_id,
						idempotency_key: idem
					})
				}
			);
			rollbackConfirmOpen = false;
			notice =
				res.status === 'awaiting_approval'
					? 'Proposal rollback produksi menunggu persetujuan admin kedua.'
					: `Rollback ke r${res.revision_no} diantrekan.`;
			activeDeploymentId = res.deployment_id;
			logOpen = true;
			await loadStack();
		} catch (e) {
			if (e instanceof ApiError && e.code === 'STEP_UP_REQUIRED') {
				rollbackConfirmOpen = false;
				requireStepUp(executeRollback);
				return;
			}
			err = e instanceof ApiError ? e.message : 'Gagal menjalankan rollback.';
		} finally {
			opBusy = false;
		}
	}

	async function openApprovalModal(requestId: string, mode: 'approve' | 'reject') {
		err = '';
		try {
			const res = await api<{ requests: ActionRequestSummary[] }>('/action-requests?limit=50');
			const found = res.requests.find((r) => r.id === requestId) ?? null;
			if (!found) {
				err = 'Permintaan approval tidak ditemukan atau sudah kedaluwarsa.';
				return;
			}
			approvalReqItem = found;
			approvalMode = mode;
			approvalModalOpen = true;
		} catch (e) {
			err = e instanceof ApiError ? e.message : 'Gagal memuat detail approval.';
		}
	}

	function openDeploymentLog(depId: string) {
		activeDeploymentId = depId;
		logOpen = true;
	}

	async function copyText(tag: string, text: string) {
		try {
			await navigator.clipboard.writeText(text);
			copiedTag = tag;
			setTimeout(() => {
				if (copiedTag === tag) copiedTag = '';
			}, 1800);
		} catch {
			// clipboard unsupported
		}
	}
</script>

<svelte:head>
	<title>{stack ? `${stack.name} — Stack — OpsKu` : 'Detail Stack — OpsKu'}</title>
</svelte:head>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-3">
		<a href="/opsku/projects" class="clay-button-secondary">
			<ArrowLeft size={16} />
			<span>Kembali ke Projects</span>
		</a>
		<button
			type="button"
			class="clay-button-secondary"
			onclick={() => loadStack(true)}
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

	{#if notice}
		<div class="status-ok rounded-2xl px-4 py-3 text-sm" role="status">{notice}</div>
	{/if}

	{#if loading}
		<div class="clay-card p-6 text-sm text-muted-foreground">Memuat detail stack...</div>
	{:else if notFound || !stack}
		<div class="clay-card space-y-3 p-6 text-center">
			<h1 class="font-display text-xl font-bold text-foreground">Stack Tidak Ditemukan</h1>
			<p class="text-sm text-muted-foreground">
				Stack dengan ID <code>{stackId}</code> tidak tersedia atau sudah dihapus.
			</p>
			<div>
				<a href="/opsku/projects" class="clay-button-primary">Kembali ke Projects</a>
			</div>
		</div>
	{:else}
		<!-- Header -->
		<section class="clay-card space-y-4 p-5 sm:p-6">
			<div class="flex flex-wrap items-start justify-between gap-3">
				<div class="min-w-0 space-y-1">
					<h1 class="font-display text-2xl font-bold text-foreground sm:text-3xl">{stack.name}</h1>
					<div class="flex flex-wrap items-center gap-2 font-mono text-xs text-muted-foreground">
						<span>{stack.project_name ?? stack.project_id}</span>
						<span>·</span>
						<a
							href="/opsku/servers/{encodeURIComponent(stack.node_id)}"
							class="underline hover:text-foreground"
						>
							{stack.node_name ?? stack.node_id}
						</a>
						<span>·</span>
						<span>r{stack.revision}</span>
					</div>
				</div>
				<div class="flex flex-wrap items-center gap-1.5">
					<span class="rounded-full px-2.5 py-1 text-xs font-semibold uppercase {envBadgeCls(stack.env)}">
						{stack.env}
					</span>
					<span class="rounded-full bg-elevated px-2.5 py-1 font-mono text-xs font-medium text-foreground">
						{stack.source_type}
					</span>
					<span class="rounded-full bg-elevated px-2.5 py-1 text-xs font-medium text-muted-foreground">
						{stack.auto_deploy ? 'Auto-Intake Aktif' : 'Manual Intake'}
					</span>
					<span class="rounded-full px-2.5 py-1 text-xs font-semibold uppercase {depStatusCls(stack.status)}">
						{stack.status}
					</span>
				</div>
			</div>
		</section>

		<!-- Deploy, Dry-Run, Safe Pull, Lifecycle & Rollback Controls -->
		{#if canRunOps}
			<section class="clay-card space-y-4 p-5 sm:p-6">
				<div class="flex flex-wrap items-center justify-between gap-3">
					<h2 class="font-display text-lg font-semibold text-foreground">
						Eksekusi &amp; Siklus Hidup
					</h2>
					{#if stack.last_good_revision_id}
						<span class="font-mono text-xs text-muted-foreground">
							Last good: {stack.last_good_commit_sha
								? stack.last_good_commit_sha.slice(0, 10)
								: stack.last_good_digest
									? stack.last_good_digest.slice(0, 19)
									: stack.last_good_revision_id.slice(0, 8)}
						</span>
					{/if}
				</div>

				<div class="flex flex-wrap items-center gap-2">
					<button
						type="button"
						class="clay-button-primary text-xs"
						disabled={opBusy}
						onclick={triggerDeploy}
					>
						<Play size={14} />
						<span>{stack.env === 'prod' ? 'Ajukan Deploy Prod' : 'Deploy Revisi'}</span>
					</button>
					<button
						type="button"
						class="clay-button-secondary text-xs"
						disabled={opBusy}
						onclick={runDryRunDiff}
					>
						<Eye size={14} />
						<span>Dry-Run Diff</span>
					</button>
					{#if stack.image_ref || stack.source_type === 'ghcr_image'}
						<button
							type="button"
							class="clay-button-secondary text-xs"
							disabled={opBusy}
							onclick={() => triggerAction('pull')}
						>
							<Download size={14} />
							<span>Safe Pull</span>
						</button>
					{/if}
					<button
						type="button"
						class="clay-button-secondary text-xs"
						disabled={opBusy}
						onclick={() => triggerAction('restart')}
					>
						<RefreshCw size={14} />
						<span>Restart</span>
					</button>
					<button
						type="button"
						class="clay-button-secondary text-xs"
						disabled={opBusy}
						onclick={() => triggerAction('stop')}
					>
						<Square size={14} />
						<span>Stop</span>
					</button>
					<button
						type="button"
						class="clay-button-secondary text-xs"
						disabled={opBusy}
						onclick={() => triggerAction('down')}
					>
						<Power size={14} />
						<span>Down</span>
					</button>
					{#if stack.last_good_revision_id}
						<button
							type="button"
							class="clay-button-danger text-xs"
							disabled={opBusy}
							onclick={() => (rollbackConfirmOpen = true)}
						>
							<RotateCcw size={14} />
							<span>Rollback Terverifikasi</span>
						</button>
					{/if}
				</div>

				{#if dryRunResult}
					<div class="rounded-2xl border border-border/60 bg-elevated p-4 text-xs space-y-2">
						<div class="flex items-center justify-between gap-2">
							<span class="font-semibold text-foreground">
								Preview Dry-Run Revisi r{dryRunResult.revision_no}
							</span>
							<button
								type="button"
								class="underline text-muted-foreground hover:text-foreground"
								onclick={() => (dryRunResult = null)}
							>
								Tutup
							</button>
						</div>
						{#if dryRunResult.compose_lint}
							<div class="text-muted-foreground">
								Compose Linter: {dryRunResult.compose_lint.passed ? 'Lolos' : 'Error'} ({dryRunResult.compose_lint.error_count} error, {dryRunResult.compose_lint.warn_count} warning)
							</div>
						{/if}
						{#if dryRunResult.preview}
							<pre class="overflow-x-auto font-mono text-[11px] text-foreground">{JSON.stringify(dryRunResult.preview, null, 2)}</pre>
						{/if}
					</div>
				{/if}
			</section>
		{/if}

		<!-- Webhook Delivery & Secret Rotation -->
		<section class="clay-card space-y-4 p-5 sm:p-6">
			<div class="flex flex-wrap items-center justify-between gap-3">
				<div class="flex items-center gap-2">
					<Webhook size={18} class="text-primary" />
					<h2 class="font-display text-lg font-semibold text-foreground">
						Webhook Delivery &amp; Secret
					</h2>
				</div>
				{#if canEdit}
					<button
						type="button"
						class="clay-button-secondary text-xs"
						onclick={() => (rotateConfirmOpen = true)}
					>
						<KeyRound size={14} />
						<span>Putar Secret Webhook</span>
					</button>
				{/if}
			</div>

			<div class="grid gap-3 sm:grid-cols-2">
				<div class="space-y-1 text-xs">
					<div class="font-semibold text-foreground">URL Webhook (HMAC-SHA256)</div>
					<div class="flex items-center gap-2">
						<code class="flex-1 overflow-x-auto rounded-xl bg-elevated px-3 py-2 font-mono">
							{stack.webhook_url}
						</code>
						<button
							type="button"
							class="clay-button-secondary px-3 py-2"
							onclick={() => copyText('wh-url', stack?.webhook_url ?? '')}
							aria-label="Salin URL webhook"
						>
							{#if copiedTag === 'wh-url'}
								<Check size={14} />
							{:else}
								<Copy size={14} />
							{/if}
						</button>
					</div>
				</div>

				<div class="space-y-1 text-xs">
					<div class="font-semibold text-foreground">Versi Secret &amp; Atribusi</div>
					<div class="rounded-xl bg-elevated px-3 py-2 text-muted-foreground">
						Key v{stack.webhook_key_version} ·
						{#if stack.source_type === 'git_repo'}
							GitHub <code>push</code> ({stack.git_branch ?? '-'}, repo #{stack.git_repo_id ?? 'belum dipin'})
						{:else if stack.source_type === 'ghcr_image'}
							GHCR <code>package:published</code> ({stack.ghcr_package ?? '-'}:{stack.ghcr_tag ?? '-'})
						{:else}
							Compose inline (tidak menerima webhook)
						{/if}
					</div>
				</div>
			</div>
		</section>

		<!-- Source, Compose Linter, Encrypted Env Vault & Diff Editor -->
		<StackEditor
			{stack}
			{canEdit}
			onSaved={() => loadStack(true)}
			onRequireStepUp={requireStepUp}
		/>

		<!-- Immutable Deployment Revisions -->
		<section class="clay-card space-y-4 p-5 sm:p-6">
			<div class="flex items-center gap-2">
				<History size={18} class="text-primary" />
				<h2 class="font-display text-lg font-semibold text-foreground">
					Revisi Sumber Immutable ({stack.revisions.length})
				</h2>
			</div>

			{#if stack.revisions.length === 0}
				<p class="text-xs text-muted-foreground">Belum ada riwayat revisi tercatat.</p>
			{:else}
				<div class="space-y-2">
					{#each stack.revisions as rev (rev.id)}
						<div class="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-border/60 bg-elevated px-4 py-2.5 text-xs">
							<div class="flex flex-wrap items-center gap-2.5">
								<span class="rounded-full bg-surface px-2.5 py-0.5 font-mono font-semibold text-foreground">
									r{rev.revision_no}
								</span>
								<span class="font-mono text-muted-foreground">{rev.source_type}</span>
								<span class="font-mono text-muted-foreground">
									hash {rev.manifest_hash.slice(0, 12)}
								</span>
								{#if rev.commit_sha}
									<span class="font-mono text-foreground">
										commit {rev.commit_sha.slice(0, 10)}
									</span>
								{/if}
								{#if rev.image_digest}
									<span class="font-mono text-foreground">
										{rev.image_digest.slice(0, 19)}
									</span>
								{/if}
								<span class="text-muted-foreground">env v{rev.env_version}</span>
							</div>
							<div class="text-muted-foreground">
								{rev.created_by} · {formatUnixDateTime(rev.created_at)}
							</div>
						</div>
					{/each}
				</div>
			{/if}
		</section>

		<!-- Deployment & Delivery History -->
		{#if stack.deployments.length > 0}
			<section class="clay-card space-y-3 p-5 sm:p-6">
				<h2 class="font-display text-lg font-semibold text-foreground">
					Riwayat Deployment &amp; Proposal
				</h2>
				<div class="space-y-2">
					{#each stack.deployments as dep (dep.id)}
						<div class="flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-border/60 bg-elevated px-4 py-2.5 text-xs">
							<div class="flex flex-wrap items-center gap-2">
								<span class="rounded-full px-2 py-0.5 font-mono text-[11px] font-semibold uppercase {depStatusCls(dep.status)}">
									{dep.status}
								</span>
								<span class="font-mono text-muted-foreground">{dep.trigger_type}</span>
								<span class="text-muted-foreground">· {dep.actor}</span>
								<span class="text-muted-foreground">· {formatUnixDateTime(dep.created_at)}</span>
							</div>
							<div class="flex flex-wrap items-center gap-2">
								{#if dep.request_id && dep.status === 'awaiting_approval' && isAdmin}
									<button
										type="button"
										class="clay-button-primary px-3 py-1.5 text-xs"
										onclick={() => dep.request_id && openApprovalModal(dep.request_id, 'approve')}
									>
										Setujui Produksi
									</button>
									<button
										type="button"
										class="clay-button-secondary px-3 py-1.5 text-xs"
										onclick={() => dep.request_id && openApprovalModal(dep.request_id, 'reject')}
									>
										Tolak
									</button>
								{/if}
								<button
									type="button"
									class="clay-button-secondary px-3 py-1.5 text-xs"
									onclick={() => openDeploymentLog(dep.id)}
								>
									<Terminal size={13} />
									<span>Log</span>
								</button>
							</div>
						</div>
					{/each}
				</div>
			</section>
		{/if}

		<!-- Delete Danger Zone -->
		{#if canEdit}
			<section class="clay-card flex flex-wrap items-center justify-between gap-3 border border-rose-500/30 p-5">
				<div>
					<h2 class="font-display text-sm font-bold text-foreground">Hapus Stack</h2>
					<p class="text-xs text-muted-foreground">
						Hanya tersedia jika tidak ada job aktif atau menunggu persetujuan.
					</p>
				</div>
				<button
					type="button"
					class="clay-button-danger text-xs"
					onclick={() => {
						deleteTyped = '';
						deleteConfirmOpen = true;
					}}
				>
					<Trash2 size={14} />
					<span>Hapus Stack</span>
				</button>
			</section>
		{/if}
	{/if}
</div>

<!-- Rotate Secret Confirmation Modal -->
{#if rotateConfirmOpen && stack}
	<div
		use:portal
		class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-sm"
		role="dialog"
		aria-modal="true"
		aria-labelledby="rotate-wh-title"
	>
		<div class="clay-card w-full max-w-md space-y-4 p-6">
			<div class="flex items-center justify-between">
				<h2 id="rotate-wh-title" class="font-display text-lg font-bold text-foreground">
					Putar Secret Webhook?
				</h2>
				<button
					type="button"
					class="clay-button-secondary p-2"
					onclick={() => (rotateConfirmOpen = false)}
					aria-label="Tutup konfirmasi rotasi"
				>
					<X size={16} />
				</button>
			</div>
			<p class="text-sm text-muted-foreground">
				Secret lama untuk <strong>{stack.name}</strong> akan langsung tidak valid. Anda harus memperbarui secret di pengaturan GitHub webhook setelah rotasi.
			</p>
			<div class="flex justify-end gap-2">
				<button
					type="button"
					class="clay-button-secondary"
					onclick={() => (rotateConfirmOpen = false)}
				>
					Batal
				</button>
				<button
					type="button"
					class="clay-button-primary"
					disabled={rotateBusy}
					onclick={executeRotateWebhook}
				>
					{rotateBusy ? 'Memutar...' : 'Putar Secret'}
				</button>
			</div>
		</div>
	</div>
{/if}

<!-- One-Time Rotated Secret Modal -->
{#if rotatedSecret}
	<div
		use:portal
		class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-sm"
		role="dialog"
		aria-modal="true"
		aria-labelledby="rotated-wh-title"
	>
		<div class="clay-card w-full max-w-lg space-y-4 p-6">
			<div class="flex items-center gap-2">
				<Lock size={18} class="text-primary" />
				<h2 id="rotated-wh-title" class="font-display text-lg font-bold text-foreground">
					Secret Webhook Baru (v{rotatedSecret.webhook_key_version})
				</h2>
			</div>
			<div class="status-warn rounded-2xl px-3.5 py-2.5 text-xs">
				Salin secret baru ini sekarang. Setelah dialog ditutup, nilai ini tidak akan ditampilkan kembali.
			</div>
			<div class="flex items-center gap-2">
				<code class="flex-1 overflow-x-auto rounded-xl bg-elevated px-3 py-2 font-mono text-xs">
					{rotatedSecret.webhook_secret}
				</code>
				<button
					type="button"
					class="clay-button-secondary px-3 py-2"
					onclick={() => copyText('rot-sec', rotatedSecret?.webhook_secret ?? '')}
				>
					{#if copiedTag === 'rot-sec'}
						<Check size={14} />
					{:else}
						<Copy size={14} />
					{/if}
				</button>
			</div>
			<div class="flex justify-end">
				<button type="button" class="clay-button-primary" onclick={() => (rotatedSecret = null)}>
					Tutup
				</button>
			</div>
		</div>
	</div>
{/if}

<!-- Delete Confirmation Modal -->
{#if deleteConfirmOpen && stack}
	<div
		use:portal
		class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-sm"
		role="dialog"
		aria-modal="true"
		aria-labelledby="delete-stack-title"
	>
		<div class="clay-card w-full max-w-md space-y-4 p-6">
			<div class="flex items-center justify-between">
				<h2 id="delete-stack-title" class="font-display text-lg font-bold text-foreground">
					Hapus Stack {stack.name}
				</h2>
				<button
					type="button"
					class="clay-button-secondary p-2"
					onclick={() => (deleteConfirmOpen = false)}
					aria-label="Tutup konfirmasi hapus"
				>
					<X size={16} />
				</button>
			</div>
			<p class="text-sm text-muted-foreground">
				Ketik <code>{stack.name}</code> untuk menghapus stack, revisi sumber, dan konfigurasi vault-nya dari Core.
			</p>
			<input
				type="text"
				class="clay-input font-mono text-xs"
				bind:value={deleteTyped}
				placeholder={stack.name}
			/>
			<div class="flex justify-end gap-2">
				<button
					type="button"
					class="clay-button-secondary"
					onclick={() => (deleteConfirmOpen = false)}
				>
					Batal
				</button>
				<button
					type="button"
					class="clay-button-danger"
					disabled={deleteBusy || deleteTyped.trim() !== stack.name}
					onclick={executeDeleteStack}
				>
					{deleteBusy ? 'Menghapus...' : 'Hapus Permanen'}
				</button>
			</div>
		</div>
	</div>
{/if}

<!-- Rollback Confirmation Modal -->
{#if rollbackConfirmOpen && stack}
	<div
		use:portal
		class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-sm"
		role="dialog"
		aria-modal="true"
		aria-labelledby="rollback-stack-title"
	>
		<div class="clay-card w-full max-w-md space-y-4 p-6">
			<div class="flex items-center justify-between">
				<h2 id="rollback-stack-title" class="font-display text-lg font-bold text-foreground">
					Rollback Stack {stack.name}?
				</h2>
				<button
					type="button"
					class="clay-button-secondary p-2"
					onclick={() => (rollbackConfirmOpen = false)}
					aria-label="Tutup konfirmasi rollback"
				>
					<X size={16} />
				</button>
			</div>
			<p class="text-sm text-muted-foreground">
				Stack akan dikembalikan ke revisi terverifikasi terakhir ({stack.last_good_revision_id?.slice(0, 8) ?? '-'}) dan kesehatan layanan akan diperiksa ulang.
			</p>
			<div class="flex justify-end gap-2">
				<button
					type="button"
					class="clay-button-secondary"
					onclick={() => (rollbackConfirmOpen = false)}
				>
					Batal
				</button>
				<button
					type="button"
					class="clay-button-danger"
					disabled={opBusy}
					onclick={executeRollback}
				>
					{opBusy ? 'Memproses...' : 'Jalankan Rollback'}
				</button>
			</div>
		</div>
	</div>
{/if}

<DeploymentLog
	bind:open={logOpen}
	deploymentId={activeDeploymentId}
	onTerminal={() => loadStack(true)}
/>

<Approval
	bind:open={approvalModalOpen}
	mode={approvalMode}
	requestItem={approvalReqItem}
	onDone={() => loadStack(true)}
	onNeedStepUp={() => requireStepUp(async () => {})}
/>

<StepUpModal bind:open={stepUpOpen} totpEnabled={data.totpEnabled} onVerified={onStepUpVerified} />
