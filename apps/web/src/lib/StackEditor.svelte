<script lang="ts">
	import {
		ShieldCheck,
		CheckCircle2,
		AlertTriangle,
		XCircle,
		Plus,
		Trash2,
		Save,
		Lock,
		GitBranch
	} from '@lucide/svelte';
	import {
		api,
		ApiError,
		type ComposeLintReport,
		type StackDetailResponse,
		type StackSummary
	} from '#lib/api';
	import ChoiceCards from '#lib/components/ChoiceCards.svelte';

	let {
		stack,
		canEdit = false,
		onSaved,
		onRequireStepUp
	}: {
		stack: StackDetailResponse;
		canEdit?: boolean;
		onSaved?: (updated: StackSummary) => void | Promise<void>;
		onRequireStepUp?: (retryFn: () => Promise<void>) => void;
	} = $props();

	const SOURCE_OPTIONS = [
		{ value: 'compose_inline', label: 'Compose Inline', description: 'YAML tersimpan terenkripsi' },
		{ value: 'git_repo', label: 'Git Repo', description: 'Webhook push & branch pin' },
		{ value: 'ghcr_image', label: 'GHCR Image', description: 'Tag + sha256 digest pin' }
	];

	let sourceType = $state<string>('compose_inline');
	let approvedWorkspace = $state('');
	let composePath = $state('');
	let composeInline = $state('');
	let gitRepoId = $state('');
	let gitRepoUrl = $state('');
	let gitBranch = $state('');
	let gitToken = $state('');
	let imageRef = $state('');
	let ghcrOwnerId = $state('');
	let ghcrOwner = $state('');
	let ghcrPackage = $state('');
	let ghcrTag = $state('');
	let registryAuth = $state('');
	let autoDeploy = $state(false);
	let healthcheckUrl = $state('');

	// Masked env vault state: keys preserved as masked unless queued for removal or overwritten via pendingEntries
	let removedEnvKeys = $state<string[]>([]);
	let pendingEnvEntries = $state<Array<{ id: string; key: string; value: string }>>([]);

	let lintBusy = $state(false);
	let lintReport = $state<ComposeLintReport | null>(null);
	let saveBusy = $state(false);
	let saveErr = $state('');
	let saveNotice = $state('');

	let lastSyncedStackKey = '';

	function syncFromStack(s: StackDetailResponse) {
		sourceType = s.source_type;
		approvedWorkspace = s.approved_workspace ?? '';
		composePath = s.compose_path ?? '';
		composeInline = s.compose_inline ?? '';
		gitRepoId = s.git_repo_id !== null ? String(s.git_repo_id) : '';
		gitRepoUrl = s.git_repo_url ?? '';
		gitBranch = s.git_branch ?? '';
		gitToken = '';
		imageRef = s.image_ref ?? '';
		ghcrOwnerId = s.ghcr_owner_id !== null ? String(s.ghcr_owner_id) : '';
		ghcrOwner = s.ghcr_owner ?? '';
		ghcrPackage = s.ghcr_package ?? '';
		ghcrTag = s.ghcr_tag ?? '';
		registryAuth = '';
		autoDeploy = s.auto_deploy;
		healthcheckUrl = s.healthcheck_url ?? '';
		removedEnvKeys = [];
		pendingEnvEntries = [];
		lintReport = null;
	}

	$effect(() => {
		const nextKey = `${stack.id}:${stack.revision}:${stack.updated_at}`;
		if (nextKey !== lastSyncedStackKey) {
			lastSyncedStackKey = nextKey;
			syncFromStack(stack);
		}
	});

	let activeExistingKeys = $derived(
		stack.env_keys.filter((k) => !removedEnvKeys.includes(k))
	);

	let changedFields = $derived.by(() => {
		const diffs: string[] = [];
		if (sourceType !== stack.source_type) {
			diffs.push(`source_type: ${stack.source_type} -> ${sourceType}`);
		}
		if ((approvedWorkspace.trim() || null) !== stack.approved_workspace) {
			diffs.push('approved_workspace');
		}
		if ((composePath.trim() || null) !== stack.compose_path) {
			diffs.push('compose_path');
		}
		if (sourceType === 'compose_inline' && composeInline !== (stack.compose_inline ?? '')) {
			diffs.push('compose_inline');
		}
		if (gitRepoUrl.trim() !== (stack.git_repo_url ?? '')) {
			diffs.push('git_repo_url');
		}
		if (gitBranch.trim() !== (stack.git_branch ?? '')) {
			diffs.push('git_branch');
		}
		if ((gitRepoId.trim() || '') !== (stack.git_repo_id !== null ? String(stack.git_repo_id) : '')) {
			diffs.push('git_repo_id');
		}
		if (gitToken.trim()) {
			diffs.push('git_token (diperbarui)');
		}
		if (imageRef.trim() !== (stack.image_ref ?? '')) {
			diffs.push('image_ref');
		}
		if (ghcrPackage.trim() !== (stack.ghcr_package ?? '')) {
			diffs.push('ghcr_package');
		}
		if (ghcrTag.trim() !== (stack.ghcr_tag ?? '')) {
			diffs.push('ghcr_tag');
		}
		if (registryAuth.trim()) {
			diffs.push('registry_auth (diperbarui)');
		}
		if (autoDeploy !== stack.auto_deploy) {
			diffs.push(`auto_deploy: ${stack.auto_deploy ? 'aktif' : 'nonaktif'} -> ${autoDeploy ? 'aktif' : 'nonaktif'}`);
		}
		if ((healthcheckUrl.trim() || null) !== stack.healthcheck_url) {
			diffs.push('healthcheck_url');
		}
		if (removedEnvKeys.length > 0) {
			diffs.push(`hapus env: ${removedEnvKeys.join(', ')}`);
		}
		const addedKeys = pendingEnvEntries.map((e) => e.key.trim()).filter(Boolean);
		if (addedKeys.length > 0) {
			diffs.push(`set env: ${addedKeys.join(', ')}`);
		}
		return diffs;
	});

	function toggleRemoveEnvKey(key: string) {
		if (removedEnvKeys.includes(key)) {
			removedEnvKeys = removedEnvKeys.filter((k) => k !== key);
		} else {
			removedEnvKeys = [...removedEnvKeys, key];
		}
	}

	function addEnvRow() {
		pendingEnvEntries = [
			...pendingEnvEntries,
			{ id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`, key: '', value: '' }
		];
	}

	function removePendingRow(id: string) {
		pendingEnvEntries = pendingEnvEntries.filter((row) => row.id !== id);
	}

	async function runInlineLint(): Promise<ComposeLintReport | null> {
		if (!composeInline.trim()) {
			lintReport = null;
			return null;
		}
		lintBusy = true;
		saveErr = '';
		try {
			lintReport = await api<ComposeLintReport>('/compose/lint', {
				method: 'POST',
				body: JSON.stringify({ yaml: composeInline })
			});
			return lintReport;
		} catch (e) {
			saveErr = e instanceof ApiError ? e.message : 'Gagal menjalankan linter compose.';
			return null;
		} finally {
			lintBusy = false;
		}
	}

	async function executeSave() {
		if (!canEdit || saveBusy) return;
		saveErr = '';
		saveNotice = '';

		if (sourceType === 'compose_inline') {
			const rep = await runInlineLint();
			if (!rep || !rep.passed) {
				saveErr = 'Compose YAML gagal melewati Security Linter. Perbaiki error terlebih dahulu.';
				return;
			}
		}

		const setMap: Record<string, string> = {};
		for (const row of pendingEnvEntries) {
			const k = row.key.trim();
			if (!k && !row.value) continue;
			if (!k) {
				saveErr = 'Nama key env var wajib diisi.';
				return;
			}
			setMap[k] = row.value;
		}

		const parsedRepoId = gitRepoId.trim() ? Number(gitRepoId.trim()) : null;
		if (gitRepoId.trim() && (!Number.isInteger(parsedRepoId) || (parsedRepoId ?? 0) <= 0)) {
			saveErr = 'GitHub Repo ID harus berupa angka positif.';
			return;
		}
		const parsedOwnerId = ghcrOwnerId.trim() ? Number(ghcrOwnerId.trim()) : null;
		if (ghcrOwnerId.trim() && (!Number.isInteger(parsedOwnerId) || (parsedOwnerId ?? 0) <= 0)) {
			saveErr = 'GHCR Owner ID harus berupa angka positif.';
			return;
		}

		const payload: Record<string, unknown> = {
			source_type: sourceType,
			approved_workspace: approvedWorkspace.trim() || null,
			compose_path: composePath.trim() || null,
			git_repo_id: parsedRepoId,
			git_repo_url: gitRepoUrl.trim() || null,
			git_branch: gitBranch.trim() || null,
			image_ref: imageRef.trim() || null,
			ghcr_owner_id: parsedOwnerId,
			ghcr_owner: ghcrOwner.trim() || null,
			ghcr_package: ghcrPackage.trim() || null,
			ghcr_tag: ghcrTag.trim() || null,
			auto_deploy: autoDeploy,
			healthcheck_url: healthcheckUrl.trim() || null
		};

		if (sourceType === 'compose_inline' || composeInline.trim()) {
			payload.compose_inline = composeInline.trim() ? composeInline : null;
		}
		if (gitToken.trim()) {
			payload.git_token = gitToken.trim();
		}
		if (registryAuth.trim()) {
			payload.registry_auth = registryAuth.trim();
		}
		if (Object.keys(setMap).length > 0 || removedEnvKeys.length > 0) {
			payload.env_vars = {
				set: setMap,
				remove: removedEnvKeys
			};
		}

		saveBusy = true;
		try {
			const updated = await api<StackSummary>(`/stacks/${encodeURIComponent(stack.id)}`, {
				method: 'PATCH',
				body: JSON.stringify(payload)
			});
			saveNotice = `Konfigurasi tersimpan sebagai revisi r${updated.revision}.`;
			removedEnvKeys = [];
			pendingEnvEntries = [];
			gitToken = '';
			registryAuth = '';
			await onSaved?.(updated);
		} catch (e) {
			if (e instanceof ApiError && e.code === 'STEP_UP_REQUIRED' && onRequireStepUp) {
				onRequireStepUp(executeSave);
				return;
			}
			saveErr = e instanceof ApiError ? e.message : 'Gagal menyimpan konfigurasi stack.';
		} finally {
			saveBusy = false;
		}
	}
</script>

<div class="space-y-6">
	{#if saveErr}
		<div class="status-danger flex items-center gap-2 rounded-2xl px-4 py-3 text-sm" role="alert">
			<XCircle size={18} />
			<span>{saveErr}</span>
		</div>
	{/if}

	{#if saveNotice}
		<div class="status-ok flex items-center gap-2 rounded-2xl px-4 py-3 text-sm" role="status">
			<CheckCircle2 size={18} />
			<span>{saveNotice}</span>
		</div>
	{/if}

	<!-- Source & Webhook Pinning -->
	<section class="clay-card space-y-4 p-5 sm:p-6">
		<div class="flex flex-wrap items-center justify-between gap-2">
			<div class="flex items-center gap-2">
				<GitBranch size={18} class="text-primary" />
				<h2 class="font-display text-lg font-semibold text-foreground">Sumber &amp; Konfigurasi</h2>
			</div>
			{#if !canEdit}
				<span class="rounded-full bg-elevated px-3 py-1 text-xs font-medium text-muted-foreground">
					Mode baca saja
				</span>
			{/if}
		</div>

		<fieldset disabled={!canEdit || saveBusy} class="space-y-4">
			<div class="space-y-1.5">
				<span class="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
					Tipe Sumber Stack
				</span>
				<ChoiceCards
					label="Tipe Sumber Stack"
					options={SOURCE_OPTIONS}
					bind:value={sourceType}
					columns="sm:grid-cols-3"
				/>
			</div>

			<div class="grid gap-3 sm:grid-cols-2">
				<label class="space-y-1 text-sm">
					<span class="font-medium text-foreground">Approved Workspace</span>
					<input
						type="text"
						class="clay-input font-mono text-xs"
						bind:value={approvedWorkspace}
						placeholder="/srv/stacks/api"
					/>
				</label>
				<label class="space-y-1 text-sm">
					<span class="font-medium text-foreground">Compose Path (relatif)</span>
					<input
						type="text"
						class="clay-input font-mono text-xs"
						bind:value={composePath}
						placeholder="docker-compose.yml"
					/>
				</label>
			</div>

			{#if sourceType === 'compose_inline'}
				<div class="space-y-2">
					<div class="flex flex-wrap items-center justify-between gap-2">
						<label for="compose-inline-editor" class="text-sm font-medium text-foreground">
							Docker Compose YAML (Terenkripsi AES-256-GCM saat disimpan)
						</label>
						<button
							type="button"
							class="clay-button-secondary text-xs"
							onclick={runInlineLint}
							disabled={lintBusy}
						>
							<ShieldCheck size={14} />
							<span>{lintBusy ? 'Memeriksa...' : 'Periksa Linter'}</span>
						</button>
					</div>
					<textarea
						id="compose-inline-editor"
						class="clay-input min-h-[200px] font-mono text-xs leading-relaxed"
						bind:value={composeInline}
						spellcheck="false"
						placeholder="services:\n  web:\n    image: nginx:1.27"
					></textarea>

					{#if lintReport}
						<div
							class="rounded-2xl border p-3 text-xs {lintReport.passed
								? 'status-ok border-emerald-500/30'
								: 'status-danger border-rose-500/30'}"
						>
							<div class="flex flex-wrap items-center justify-between gap-2 font-semibold">
								<span>{lintReport.passed ? 'Compose Lolos Linter' : 'Compose Diblokir Linter'}</span>
								<span>{lintReport.error_count} error · {lintReport.warn_count} warning</span>
							</div>
							{#if lintReport.findings.length > 0}
								<ul class="mt-2 space-y-1">
									{#each lintReport.findings as f, idx (idx)}
										<li class="flex items-start gap-1.5">
											{#if f.severity === 'error'}
												<XCircle size={13} class="mt-0.5 shrink-0" />
											{:else}
												<AlertTriangle size={13} class="mt-0.5 shrink-0" />
											{/if}
											<span>
												Baris {f.line} [<code>{f.rule}</code>]: {f.message}
											</span>
										</li>
									{/each}
								</ul>
							{/if}
						</div>
					{/if}
				</div>
			{:else if sourceType === 'git_repo'}
				<div class="grid gap-3 sm:grid-cols-2">
					<label class="space-y-1 text-sm">
						<span class="font-medium text-foreground">Git Repo URL (HTTPS)</span>
						<input
							type="url"
							class="clay-input font-mono text-xs"
							bind:value={gitRepoUrl}
							placeholder="https://github.com/org/repo"
						/>
					</label>
					<label class="space-y-1 text-sm">
						<span class="font-medium text-foreground">Branch Tersemat</span>
						<input
							type="text"
							class="clay-input font-mono text-xs"
							bind:value={gitBranch}
							placeholder="main"
						/>
					</label>
					<label class="space-y-1 text-sm">
						<span class="font-medium text-foreground">GitHub Repository ID (numeric)</span>
						<input
							type="text"
							inputmode="numeric"
							class="clay-input font-mono text-xs"
							bind:value={gitRepoId}
							placeholder="99001122"
						/>
					</label>
					<label class="space-y-1 text-sm">
						<span class="font-medium text-foreground">
							Git Token {stack.has_git_token ? '(tersimpan terenkripsi)' : '(opsional)'}
						</span>
						<input
							type="password"
							class="clay-input font-mono text-xs"
							bind:value={gitToken}
							autocomplete="new-password"
							placeholder={stack.has_git_token ? '•••••••• (kosongkan jika tetap)' : 'ghp_...'}
						/>
					</label>
				</div>
			{:else}
				<div class="grid gap-3 sm:grid-cols-2">
					<label class="space-y-1 text-sm sm:col-span-2">
						<span class="font-medium text-foreground">Image Ref</span>
						<input
							type="text"
							class="clay-input font-mono text-xs"
							bind:value={imageRef}
							placeholder="ghcr.io/org/app:prod"
						/>
					</label>
					<label class="space-y-1 text-sm">
						<span class="font-medium text-foreground">GHCR Owner ID (numeric)</span>
						<input
							type="text"
							inputmode="numeric"
							class="clay-input font-mono text-xs"
							bind:value={ghcrOwnerId}
							placeholder="778899"
						/>
					</label>
					<label class="space-y-1 text-sm">
						<span class="font-medium text-foreground">GHCR Owner Login</span>
						<input
							type="text"
							class="clay-input font-mono text-xs"
							bind:value={ghcrOwner}
							placeholder="busyra-tech"
						/>
					</label>
					<label class="space-y-1 text-sm">
						<span class="font-medium text-foreground">GHCR Package</span>
						<input
							type="text"
							class="clay-input font-mono text-xs"
							bind:value={ghcrPackage}
							placeholder="web"
						/>
					</label>
					<label class="space-y-1 text-sm">
						<span class="font-medium text-foreground">GHCR Tag Tersemat</span>
						<input
							type="text"
							class="clay-input font-mono text-xs"
							bind:value={ghcrTag}
							placeholder="prod"
						/>
					</label>
					<label class="space-y-1 text-sm sm:col-span-2">
						<span class="font-medium text-foreground">
							Registry Auth {stack.has_registry_auth ? '(tersimpan terenkripsi)' : '(opsional)'}
						</span>
						<input
							type="password"
							class="clay-input font-mono text-xs"
							bind:value={registryAuth}
							autocomplete="new-password"
							placeholder={stack.has_registry_auth ? '•••••••• (kosongkan jika tetap)' : 'Bearer / PAT'}
						/>
					</label>
				</div>
			{/if}

			<div class="grid gap-3 sm:grid-cols-2 sm:items-end">
				<label class="space-y-1 text-sm">
					<span class="font-medium text-foreground">Healthcheck URL (opsional)</span>
					<input
						type="url"
						class="clay-input font-mono text-xs"
						bind:value={healthcheckUrl}
						placeholder="http://127.0.0.1:3000/health"
					/>
				</label>

				<div class="flex items-center justify-between rounded-2xl bg-elevated px-4 py-2.5">
					<div>
						<div class="text-sm font-medium text-foreground">Webhook Auto-Intake</div>
						<div class="text-xs text-muted-foreground">
							{stack.env === 'prod'
								? 'Prod selalu membuka proposal approval'
								: 'Dev/staging antrekan deployment otomatis'}
						</div>
					</div>
					<button
						type="button"
						role="switch"
						aria-checked={autoDeploy}
						aria-label="Aktifkan webhook auto-intake"
						onclick={() => (autoDeploy = !autoDeploy)}
						class="relative inline-flex h-7 w-12 shrink-0 items-center rounded-full transition {autoDeploy
							? 'bg-primary'
							: 'bg-border'}"
					>
						<span
							class="inline-block h-5 w-5 transform rounded-full bg-white shadow transition {autoDeploy
								? 'translate-x-6'
								: 'translate-x-1'}"
						></span>
					</button>
				</div>
			</div>
		</fieldset>
	</section>

	<!-- Encrypted Env Vault -->
	<section class="clay-card space-y-4 p-5 sm:p-6">
		<div class="flex flex-wrap items-center justify-between gap-2">
			<div class="flex items-center gap-2">
				<Lock size={18} class="text-primary" />
				<h2 class="font-display text-lg font-semibold text-foreground">Env Vault Terenkripsi</h2>
			</div>
			{#if canEdit}
				<button type="button" class="clay-button-secondary text-xs" onclick={addEnvRow}>
					<Plus size={14} />
					<span>Tambah / Ubah Env</span>
				</button>
			{/if}
		</div>

		<p class="text-xs text-muted-foreground">
			Nilai env terenkripsi AES-256-GCM (versi {stack.env_version}) dan tidak pernah ditampilkan kembali melalui API baca.
		</p>

		{#if stack.env_keys.length === 0 && pendingEnvEntries.length === 0}
			<div class="rounded-2xl bg-elevated px-4 py-3 text-xs text-muted-foreground">
				Belum ada variabel env tersimpan di vault stack ini.
			</div>
		{:else}
			<div class="space-y-2">
				{#each stack.env_keys as envKey (envKey)}
					{@const markedRemove = removedEnvKeys.includes(envKey)}
					<div
						class="flex items-center justify-between gap-3 rounded-2xl border px-3.5 py-2 text-xs {markedRemove
							? 'border-rose-500/40 bg-rose-500/5 opacity-70'
							: 'border-border/60 bg-elevated'}"
					>
						<div class="flex min-w-0 items-center gap-3">
							<code class="font-semibold text-foreground {markedRemove ? 'line-through' : ''}">
								{envKey}
							</code>
							<span class="font-mono text-muted-foreground">••••••••</span>
						</div>
						{#if canEdit}
							<button
								type="button"
								class="clay-button-secondary px-2.5 py-1 text-xs"
								onclick={() => toggleRemoveEnvKey(envKey)}
							>
								<Trash2 size={13} />
								<span>{markedRemove ? 'Batalkan Hapus' : 'Hapus'}</span>
							</button>
						{/if}
					</div>
				{/each}
			</div>
		{/if}

		{#if canEdit && pendingEnvEntries.length > 0}
			<div class="space-y-2 border-t border-border/60 pt-3">
				<div class="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
					Entri Baru / Timpa Nilai Env
				</div>
				{#each pendingEnvEntries as entry (entry.id)}
					<div class="grid gap-2 sm:grid-cols-[1fr_1.4fr_auto]">
						<input
							type="text"
							class="clay-input font-mono text-xs"
							bind:value={entry.key}
							placeholder="NAMA_KEY"
						/>
						<input
							type="password"
							class="clay-input font-mono text-xs"
							bind:value={entry.value}
							autocomplete="new-password"
							placeholder="Nilai rahasia baru"
						/>
						<button
							type="button"
							class="clay-button-secondary px-3"
							onclick={() => removePendingRow(entry.id)}
							aria-label="Hapus baris env"
						>
							<Trash2 size={14} />
						</button>
					</div>
				{/each}
			</div>
		{/if}
	</section>

	<!-- Diff Preview & Save Bar -->
	{#if canEdit}
		<section class="clay-card flex flex-wrap items-center justify-between gap-4 p-5">
			<div class="space-y-1 text-xs">
				<div class="font-semibold text-foreground">
					{changedFields.length > 0
						? `Perubahan belum disimpan (${changedFields.length})`
						: `Konfigurasi sinkron dengan revisi r${stack.revision}`}
				</div>
				{#if changedFields.length > 0}
					<div class="font-mono text-muted-foreground">
						{changedFields.join(' · ')}
					</div>
				{:else if activeExistingKeys.length > 0}
					<div class="text-muted-foreground">
						{activeExistingKeys.length} kunci env aktif terenkripsi
					</div>
				{/if}
			</div>

			<button
				type="button"
				class="clay-button-primary"
				disabled={saveBusy || changedFields.length === 0}
				onclick={executeSave}
			>
				<Save size={16} />
				<span>{saveBusy ? 'Menyimpan...' : 'Simpan Revisi'}</span>
			</button>
		</section>
	{/if}
</div>
