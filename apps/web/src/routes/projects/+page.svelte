<script lang="ts">
	import { onMount } from 'svelte';
	import {
		FolderGit2,
		Plus,
		Server,
		ArrowRight,
		X,
		Copy,
		Check,
		ShieldAlert,
		Layers,
		Lock
	} from '@lucide/svelte';
	import {
		api,
		ApiError,
		setCsrfToken,
		type AuthMeResponse,
		type NodeSummary,
		type ProjectSummary,
		type StackSummary
	} from '#lib/api';
	import ChoiceCards from '#lib/components/ChoiceCards.svelte';
	import StepUpModal from '#lib/components/StepUpModal.svelte';

	let { data } = $props();
	let role = $derived(data.user?.role ?? 'viewer');
	let isAdmin = $derived(role === 'admin');
	let canWriteNonProd = $derived(role === 'operator' || role === 'admin');

	let projects = $state<ProjectSummary[]>([]);
	let stacks = $state<StackSummary[]>([]);
	let nodes = $state<NodeSummary[]>([]);
	let loading = $state(true);
	let err = $state('');
	let notice = $state('');

	// Step-up modal state
	let stepUpOpen = $state(false);
	let pendingAfterStepUp: (() => void | Promise<void>) | null = null;

	// Create project modal
	let projModalOpen = $state(false);
	let projName = $state('');
	let projSlug = $state('');
	let projDesc = $state('');
	let projBusy = $state(false);
	let projErr = $state('');

	// Create stack modal
	let stackModalOpen = $state(false);
	let stackProjectId = $state('');
	let stackEnvId = $state('');
	let stackEnvName = $state<'dev' | 'staging' | 'prod'>('dev');
	let stackNodeId = $state('');
	let stackName = $state('');
	let stackSourceType = $state<'compose_inline' | 'git_repo' | 'ghcr_image'>('compose_inline');
	let stackWorkspace = $state('');
	let stackComposePath = $state('docker-compose.yml');
	let stackComposeYaml = $state('services:\n  web:\n    image: nginx:1.27\n');
	let stackGitRepoId = $state('');
	let stackGitRepoUrl = $state('');
	let stackGitBranch = $state('main');
	let stackImageRef = $state('');
	let stackGhcrOwnerId = $state('');
	let stackGhcrOwner = $state('');
	let stackGhcrPkg = $state('');
	let stackGhcrTag = $state('');
	let stackAutoDeploy = $state(false);
	let stackBusy = $state(false);
	let stackErr = $state('');

	// One-time revealed webhook secret after stack creation
	let secretReveal = $state<{
		stackName: string;
		stackId: string;
		webhookUrl: string;
		webhookSecret: string;
	} | null>(null);
	let copiedTag = $state('');

	const ENV_ORDER: Array<'dev' | 'staging' | 'prod'> = ['dev', 'staging', 'prod'];
	const SOURCE_OPTIONS = [
		{ value: 'compose_inline', label: 'Compose Inline', description: 'YAML terenkripsi' },
		{ value: 'git_repo', label: 'Git Repo', description: 'Webhook GitHub push' },
		{ value: 'ghcr_image', label: 'GHCR Image', description: 'Package sha256 digest' }
	];

	function portal(node: HTMLElement) {
		document.body.appendChild(node);
		return {
			destroy() {
				node.remove();
			}
		};
	}

	async function loadAll() {
		err = '';
		try {
			const [projRes, stackRes, nodeRes] = await Promise.all([
				api<{ projects: ProjectSummary[] }>('/projects'),
				api<{ stacks: StackSummary[] }>('/stacks'),
				api<{ nodes: NodeSummary[] }>('/nodes')
			]);
			projects = Array.isArray(projRes?.projects) ? projRes.projects : [];
			stacks = Array.isArray(stackRes?.stacks) ? stackRes.stacks : [];
			nodes = Array.isArray(nodeRes?.nodes) ? nodeRes.nodes : [];
		} catch (e) {
			err = e instanceof ApiError ? e.message : 'Gagal memuat daftar proyek dan stack.';
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		void loadAll();
	});

	async function onStepUpVerified() {
		try {
			const me = await api<AuthMeResponse>('/auth/me');
			setCsrfToken(me.csrf);
		} catch {
			// continue and let retry check auth cleanly
		}
		const fn = pendingAfterStepUp;
		pendingAfterStepUp = null;
		if (fn) await fn();
	}

	function stacksFor(projectId: string, envId: string): StackSummary[] {
		return stacks.filter((s) => s.project_id === projectId && s.environment_id === envId);
	}

	function envBadgeCls(env: string): string {
		if (env === 'prod') return 'status-danger';
		if (env === 'staging') return 'status-warn';
		return 'status-ok';
	}

	function openProjectModal() {
		projName = '';
		projSlug = '';
		projDesc = '';
		projErr = '';
		projModalOpen = true;
	}

	async function submitProject(e: SubmitEvent) {
		e.preventDefault();
		if (projBusy) return;
		projErr = '';
		projBusy = true;
		try {
			await api('/projects', {
				method: 'POST',
				body: JSON.stringify({
					name: projName.trim(),
					slug: projSlug.trim() || undefined,
					description: projDesc.trim() || undefined
				})
			});
			projModalOpen = false;
			notice = 'Proyek baru berhasil dibuat.';
			await loadAll();
		} catch (error) {
			projErr = error instanceof ApiError ? error.message : 'Gagal membuat proyek.';
		} finally {
			projBusy = false;
		}
	}

	async function addEnvironment(projectId: string, envName: 'dev' | 'staging' | 'prod') {
		err = '';
		notice = '';
		try {
			await api(`/projects/${encodeURIComponent(projectId)}/environments`, {
				method: 'POST',
				body: JSON.stringify({ name: envName })
			});
			notice = `Environment ${envName} ditambahkan.`;
			await loadAll();
		} catch (e) {
			if (e instanceof ApiError && e.code === 'STEP_UP_REQUIRED') {
				pendingAfterStepUp = () => addEnvironment(projectId, envName);
				stepUpOpen = true;
				return;
			}
			err = e instanceof ApiError ? e.message : 'Gagal menambahkan environment.';
		}
	}

	let eligibleNodes = $derived(
		nodes.filter((n) => !n.revoked_at && n.env === stackEnvName)
	);

	let nodeOptions = $derived(
		eligibleNodes.map((n) => ({
			value: n.id,
			label: n.name,
			description: `${n.env} · ${n.status}`
		}))
	);

	function openStackModal(projectId: string, envId: string, envName: 'dev' | 'staging' | 'prod') {
		stackProjectId = projectId;
		stackEnvId = envId;
		stackEnvName = envName;
		const matching = nodes.filter((n) => !n.revoked_at && n.env === envName);
		stackNodeId = matching[0]?.id ?? '';
		stackName = '';
		stackSourceType = 'compose_inline';
		stackWorkspace = '';
		stackComposePath = 'docker-compose.yml';
		stackComposeYaml = 'services:\n  web:\n    image: nginx:1.27\n';
		stackGitRepoId = '';
		stackGitRepoUrl = '';
		stackGitBranch = 'main';
		stackImageRef = '';
		stackGhcrOwnerId = '';
		stackGhcrOwner = '';
		stackGhcrPkg = '';
		stackGhcrTag = envName;
		stackAutoDeploy = false;
		stackErr = '';
		stackModalOpen = true;
	}

	async function submitStack(e: SubmitEvent) {
		e.preventDefault();
		if (stackBusy) return;
		stackErr = '';
		if (!stackNodeId) {
			stackErr = `Tidak ada node aktif dengan environment '${stackEnvName}'. Enroll node terlebih dahulu.`;
			return;
		}
		const payload: Record<string, unknown> = {
			project_id: stackProjectId,
			environment_id: stackEnvId,
			node_id: stackNodeId,
			name: stackName.trim(),
			source_type: stackSourceType,
			approved_workspace: stackWorkspace.trim() || undefined,
			compose_path: stackComposePath.trim() || undefined,
			auto_deploy: stackAutoDeploy
		};
		if (stackSourceType === 'compose_inline') {
			payload.compose_inline = stackComposeYaml;
		} else if (stackSourceType === 'git_repo') {
			payload.git_repo_url = stackGitRepoUrl.trim();
			payload.git_branch = stackGitBranch.trim() || 'main';
			if (stackGitRepoId.trim()) {
				const parsed = Number(stackGitRepoId.trim());
				if (!Number.isInteger(parsed) || parsed <= 0) {
					stackErr = 'GitHub Repo ID harus angka positif.';
					return;
				}
				payload.git_repo_id = parsed;
			}
		} else {
			payload.image_ref = stackImageRef.trim();
			payload.ghcr_owner = stackGhcrOwner.trim() || undefined;
			payload.ghcr_package = stackGhcrPkg.trim() || undefined;
			payload.ghcr_tag = stackGhcrTag.trim() || undefined;
			if (stackGhcrOwnerId.trim()) {
				const parsed = Number(stackGhcrOwnerId.trim());
				if (!Number.isInteger(parsed) || parsed <= 0) {
					stackErr = 'GHCR Owner ID harus angka positif.';
					return;
				}
				payload.ghcr_owner_id = parsed;
			}
		}

		stackBusy = true;
		try {
			const created = await api<StackSummary>('/stacks', {
				method: 'POST',
				body: JSON.stringify(payload)
			});
			stackModalOpen = false;
			if (created.webhook_secret) {
				secretReveal = {
					stackName: created.name,
					stackId: created.id,
					webhookUrl: created.webhook_url,
					webhookSecret: created.webhook_secret
				};
			}
			notice = `Stack ${created.name} berhasil dibuat.`;
			await loadAll();
		} catch (error) {
			if (error instanceof ApiError && error.code === 'STEP_UP_REQUIRED') {
				stackModalOpen = false;
				pendingAfterStepUp = async () => {
					stackModalOpen = true;
				};
				stepUpOpen = true;
				return;
			}
			stackErr = error instanceof ApiError ? error.message : 'Gagal membuat stack.';
		} finally {
			stackBusy = false;
		}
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
	<title>Projects &amp; Stacks — OpsKu</title>
</svelte:head>

<div class="space-y-6">
	<div class="flex flex-wrap items-start justify-between gap-4">
		<div>
			<h1 class="font-display text-2xl font-bold text-foreground sm:text-3xl">Proyek &amp; Stack</h1>
			<p class="text-sm text-muted-foreground">
				Kelompokkan layanan per environment (dev, staging, prod), sumber Compose/Git/GHCR, env vault terenkripsi, dan webhook terverifikasi.
			</p>
		</div>
		{#if canWriteNonProd}
			<button type="button" class="clay-button-primary" onclick={openProjectModal}>
				<Plus size={16} />
				<span>Buat Proyek</span>
			</button>
		{/if}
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
		<div class="clay-card p-6 text-sm text-muted-foreground">Memuat daftar proyek...</div>
	{:else if projects.length === 0}
		<div class="clay-card space-y-3 p-8 text-center">
			<FolderGit2 size={28} class="mx-auto text-muted-foreground" />
			<div class="font-display text-lg font-semibold text-foreground">Belum Ada Proyek</div>
			<p class="mx-auto max-w-md text-sm text-muted-foreground">
				Buat proyek pertama Anda lalu tambahkan environment (dev, staging, prod) untuk mendaftarkan stack layanan.
			</p>
			{#if canWriteNonProd}
				<div>
					<button type="button" class="clay-button-primary" onclick={openProjectModal}>
						<Plus size={16} />
						<span>Buat Proyek Pertama</span>
					</button>
				</div>
			{/if}
		</div>
	{:else}
		<div class="space-y-6">
			{#each projects as project (project.id)}
				<section class="clay-card space-y-4 p-5 sm:p-6">
					<div class="flex flex-wrap items-start justify-between gap-3">
						<div class="min-w-0 space-y-1">
							<div class="flex flex-wrap items-center gap-2">
								<h2 class="font-display text-xl font-bold text-foreground">{project.name}</h2>
								<span class="rounded-full bg-elevated px-2.5 py-0.5 font-mono text-xs text-muted-foreground">
									{project.slug}
								</span>
							</div>
							{#if project.description}
								<p class="text-sm text-muted-foreground">{project.description}</p>
							{/if}
						</div>
						<div class="flex flex-wrap gap-1.5">
							{#each ENV_ORDER as envName (envName)}
								{@const exists = project.environments.some((e) => e.name === envName)}
								{@const allowedEnv = envName === 'prod' ? isAdmin : canWriteNonProd}
								{#if !exists && allowedEnv}
									<button
										type="button"
										class="clay-button-secondary px-3 py-1.5 text-xs"
										onclick={() => addEnvironment(project.id, envName)}
									>
										<Plus size={13} />
										<span>Env {envName}</span>
									</button>
								{/if}
							{/each}
						</div>
					</div>

					{#if project.environments.length === 0}
						<div class="rounded-2xl bg-elevated px-4 py-3 text-xs text-muted-foreground">
							Belum ada environment aktif. Tambahkan dev, staging, atau prod (Admin) di atas.
						</div>
					{:else}
						<div class="grid gap-4 lg:grid-cols-3">
							{#each project.environments as env (env.id)}
								{@const envStacks = stacksFor(project.id, env.id)}
								{@const canAddStack = env.name === 'prod' ? isAdmin : canWriteNonProd}
								<div class="clay-card-elevated flex flex-col justify-between space-y-3 p-4">
									<div class="space-y-3">
										<div class="flex items-center justify-between gap-2">
											<span class="rounded-full px-2.5 py-0.5 text-xs font-semibold uppercase {envBadgeCls(env.name)}">
												{env.name}
											</span>
											<span class="text-xs text-muted-foreground">
												{envStacks.length} stack
											</span>
										</div>

										{#if envStacks.length === 0}
											<p class="text-xs text-muted-foreground">Belum ada stack di {env.name}.</p>
										{:else}
											<div class="space-y-2">
												{#each envStacks as st (st.id)}
													<a
														href="/opsku/stacks/{encodeURIComponent(st.id)}"
														class="block rounded-2xl border border-border/60 bg-surface p-3 transition hover:border-primary/60"
													>
														<div class="flex items-start justify-between gap-2">
															<div class="min-w-0">
																<div class="truncate text-sm font-semibold text-foreground">
																	{st.name}
																</div>
																<div class="mt-0.5 flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground">
																	<span class="inline-flex items-center gap-1">
																		<Server size={11} />
																		{st.node_name ?? st.node_id.slice(0, 8)}
																	</span>
																	<span>·</span>
																	<span class="font-mono">{st.source_type}</span>
																	<span>·</span>
																	<span class="font-mono">r{st.revision}</span>
																</div>
															</div>
															<ArrowRight size={15} class="mt-1 shrink-0 text-muted-foreground" />
														</div>
													</a>
												{/each}
											</div>
										{/if}
									</div>

									{#if canAddStack}
										<button
											type="button"
											class="clay-button-secondary w-full justify-center text-xs"
											onclick={() =>
												openStackModal(
													project.id,
													env.id,
													env.name as 'dev' | 'staging' | 'prod'
												)}
										>
											<Plus size={14} />
											<span>Tambah Stack {env.name}</span>
										</button>
									{/if}
								</div>
							{/each}
						</div>
					{/if}
				</section>
			{/each}
		</div>
	{/if}
</div>

<!-- Modal Create Project -->
{#if projModalOpen}
	<div
		use:portal
		class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-sm"
		role="dialog"
		aria-modal="true"
		aria-labelledby="create-proj-title"
	>
		<div class="clay-card w-full max-w-md space-y-4 p-6">
			<div class="flex items-center justify-between">
				<h2 id="create-proj-title" class="font-display text-lg font-bold text-foreground">
					Buat Proyek Baru
				</h2>
				<button
					type="button"
					class="clay-button-secondary p-2"
					onclick={() => (projModalOpen = false)}
					aria-label="Tutup modal proyek"
				>
					<X size={16} />
				</button>
			</div>

			{#if projErr}
				<div class="status-danger rounded-2xl px-3 py-2 text-xs">{projErr}</div>
			{/if}

			<form onsubmit={submitProject} class="space-y-3">
				<label class="block space-y-1 text-sm">
					<span class="font-medium text-foreground">Nama Proyek</span>
					<input
						type="text"
						required
						class="clay-input"
						bind:value={projName}
						placeholder="Busyra Platform"
					/>
				</label>
				<label class="block space-y-1 text-sm">
					<span class="font-medium text-foreground">Slug (opsional)</span>
					<input
						type="text"
						class="clay-input font-mono text-xs"
						bind:value={projSlug}
						placeholder="busyra-platform"
					/>
				</label>
				<label class="block space-y-1 text-sm">
					<span class="font-medium text-foreground">Deskripsi (opsional)</span>
					<textarea
						class="clay-input min-h-[72px] text-sm"
						bind:value={projDesc}
						placeholder="Layanan backend dan web aplikasi"
					></textarea>
				</label>

				<div class="flex justify-end gap-2 pt-2">
					<button
						type="button"
						class="clay-button-secondary"
						onclick={() => (projModalOpen = false)}
					>
						Batal
					</button>
					<button type="submit" class="clay-button-primary" disabled={projBusy}>
						<span>{projBusy ? 'Menyimpan...' : 'Buat Proyek'}</span>
					</button>
				</div>
			</form>
		</div>
	</div>
{/if}

<!-- Modal Create Stack -->
{#if stackModalOpen}
	<div
		use:portal
		class="fixed inset-0 z-50 flex items-center justify-center overflow-y-auto bg-black/50 p-4 backdrop-blur-sm"
		role="dialog"
		aria-modal="true"
		aria-labelledby="create-stack-title"
	>
		<div class="clay-card my-auto w-full max-w-2xl space-y-4 p-6">
			<div class="flex items-center justify-between">
				<div class="flex items-center gap-2">
					<Layers size={18} class="text-primary" />
					<h2 id="create-stack-title" class="font-display text-lg font-bold text-foreground">
						Tambah Stack ({stackEnvName})
					</h2>
				</div>
				<button
					type="button"
					class="clay-button-secondary p-2"
					onclick={() => (stackModalOpen = false)}
					aria-label="Tutup modal stack"
				>
					<X size={16} />
				</button>
			</div>

			{#if stackErr}
				<div class="status-danger rounded-2xl px-3 py-2 text-xs">{stackErr}</div>
			{/if}

			<form onsubmit={submitStack} class="space-y-4">
				<div class="grid gap-3 sm:grid-cols-2">
					<label class="block space-y-1 text-sm">
						<span class="font-medium text-foreground">Nama Stack</span>
						<input
							type="text"
							required
							class="clay-input font-mono text-xs"
							bind:value={stackName}
							placeholder="busyra-api"
						/>
					</label>
					<label class="block space-y-1 text-sm">
						<span class="font-medium text-foreground">Approved Workspace</span>
						<input
							type="text"
							class="clay-input font-mono text-xs"
							bind:value={stackWorkspace}
							placeholder="/srv/stacks/busyra-api"
						/>
					</label>
				</div>

				<div class="space-y-1.5">
					<span class="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
						Node Target ({stackEnvName})
					</span>
					{#if nodeOptions.length === 0}
						<div class="status-warn rounded-2xl px-3 py-2 text-xs">
							Belum ada node aktif di environment <strong>{stackEnvName}</strong>.
							<a href="/opsku/servers" class="underline font-semibold">Enroll server</a> terlebih dahulu.
						</div>
					{:else}
						<ChoiceCards
							label="Node Target"
							options={nodeOptions}
							bind:value={stackNodeId}
							columns="sm:grid-cols-2"
						/>
					{/if}
				</div>

				<div class="space-y-1.5">
					<span class="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
						Tipe Sumber
					</span>
					<ChoiceCards
						label="Tipe Sumber Stack"
						options={SOURCE_OPTIONS}
						bind:value={stackSourceType}
						columns="sm:grid-cols-3"
					/>
				</div>

				{#if stackSourceType === 'compose_inline'}
					<label class="block space-y-1 text-sm">
						<span class="font-medium text-foreground">Docker Compose YAML</span>
						<textarea
							required
							class="clay-input min-h-[150px] font-mono text-xs"
							bind:value={stackComposeYaml}
							spellcheck="false"
						></textarea>
					</label>
				{:else if stackSourceType === 'git_repo'}
					<div class="grid gap-3 sm:grid-cols-2">
						<label class="block space-y-1 text-sm">
							<span class="font-medium text-foreground">Git Repo URL (HTTPS)</span>
							<input
								type="url"
								required
								class="clay-input font-mono text-xs"
								bind:value={stackGitRepoUrl}
								placeholder="https://github.com/org/repo"
							/>
						</label>
						<label class="block space-y-1 text-sm">
							<span class="font-medium text-foreground">Branch Tersemat</span>
							<input
								type="text"
								required
								class="clay-input font-mono text-xs"
								bind:value={stackGitBranch}
								placeholder="main"
							/>
						</label>
						<label class="block space-y-1 text-sm">
							<span class="font-medium text-foreground">GitHub Repo ID (untuk webhook)</span>
							<input
								type="text"
								inputmode="numeric"
								class="clay-input font-mono text-xs"
								bind:value={stackGitRepoId}
								placeholder="99001122"
							/>
						</label>
						<label class="block space-y-1 text-sm">
							<span class="font-medium text-foreground">Compose Path</span>
							<input
								type="text"
								class="clay-input font-mono text-xs"
								bind:value={stackComposePath}
								placeholder="docker-compose.yml"
							/>
						</label>
					</div>
				{:else}
					<div class="grid gap-3 sm:grid-cols-2">
						<label class="block space-y-1 text-sm sm:col-span-2">
							<span class="font-medium text-foreground">Image Ref</span>
							<input
								type="text"
								required
								class="clay-input font-mono text-xs"
								bind:value={stackImageRef}
								placeholder="ghcr.io/org/web:dev"
							/>
						</label>
						<label class="block space-y-1 text-sm">
							<span class="font-medium text-foreground">GHCR Owner ID</span>
							<input
								type="text"
								inputmode="numeric"
								class="clay-input font-mono text-xs"
								bind:value={stackGhcrOwnerId}
								placeholder="778899"
							/>
						</label>
						<label class="block space-y-1 text-sm">
							<span class="font-medium text-foreground">GHCR Owner Login</span>
							<input
								type="text"
								class="clay-input font-mono text-xs"
								bind:value={stackGhcrOwner}
								placeholder="busyra-tech"
							/>
						</label>
						<label class="block space-y-1 text-sm">
							<span class="font-medium text-foreground">Package</span>
							<input
								type="text"
								class="clay-input font-mono text-xs"
								bind:value={stackGhcrPkg}
								placeholder="web"
							/>
						</label>
						<label class="block space-y-1 text-sm">
							<span class="font-medium text-foreground">Tag Tersemat</span>
							<input
								type="text"
								class="clay-input font-mono text-xs"
								bind:value={stackGhcrTag}
								placeholder="dev"
							/>
						</label>
					</div>
				{/if}

				<div class="flex items-center justify-between rounded-2xl bg-elevated px-4 py-2.5">
					<div>
						<div class="text-sm font-medium text-foreground">Aktifkan Webhook Auto-Intake</div>
						<div class="text-xs text-muted-foreground">
							Default mati; prod selalu membuka proposal approval.
						</div>
					</div>
					<button
						type="button"
						role="switch"
						aria-checked={stackAutoDeploy}
						aria-label="Webhook auto-intake"
						onclick={() => (stackAutoDeploy = !stackAutoDeploy)}
						class="relative inline-flex h-7 w-12 shrink-0 items-center rounded-full transition {stackAutoDeploy
							? 'bg-primary'
							: 'bg-border'}"
					>
						<span
							class="inline-block h-5 w-5 transform rounded-full bg-white shadow transition {stackAutoDeploy
								? 'translate-x-6'
								: 'translate-x-1'}"
						></span>
					</button>
				</div>

				<div class="flex justify-end gap-2 pt-2">
					<button
						type="button"
						class="clay-button-secondary"
						onclick={() => (stackModalOpen = false)}
					>
						Batal
					</button>
					<button
						type="submit"
						class="clay-button-primary"
						disabled={stackBusy || nodeOptions.length === 0}
					>
						<span>{stackBusy ? 'Membuat...' : 'Simpan Stack'}</span>
					</button>
				</div>
			</form>
		</div>
	</div>
{/if}

<!-- One-time Webhook Secret Reveal -->
{#if secretReveal}
	<div
		use:portal
		class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-sm"
		role="dialog"
		aria-modal="true"
		aria-labelledby="webhook-secret-reveal-title"
	>
		<div class="clay-card w-full max-w-lg space-y-4 p-6">
			<div class="flex items-center gap-2">
				<Lock size={18} class="text-primary" />
				<h2 id="webhook-secret-reveal-title" class="font-display text-lg font-bold text-foreground">
					Secret Webhook {secretReveal.stackName}
				</h2>
			</div>
			<div class="status-warn rounded-2xl px-3.5 py-2.5 text-xs">
				Simpan webhook secret ini sekarang. Nilai ini hanya ditampilkan sekali; Anda dapat memutar ulang (rotate) kapan saja dari halaman stack.
			</div>

			<div class="space-y-3 text-xs">
				<div class="space-y-1">
					<div class="font-semibold text-foreground">Endpoint Webhook</div>
					<div class="flex items-center gap-2">
						<code class="flex-1 overflow-x-auto rounded-xl bg-elevated px-3 py-2 font-mono">
							{secretReveal.webhookUrl}
						</code>
						<button
							type="button"
							class="clay-button-secondary px-3 py-2"
							onclick={() => copyText('url', secretReveal?.webhookUrl ?? '')}
						>
							{#if copiedTag === 'url'}
								<Check size={14} />
							{:else}
								<Copy size={14} />
							{/if}
						</button>
					</div>
				</div>

				<div class="space-y-1">
					<div class="font-semibold text-foreground">Webhook HMAC Secret (X-Hub-Signature-256)</div>
					<div class="flex items-center gap-2">
						<code class="flex-1 overflow-x-auto rounded-xl bg-elevated px-3 py-2 font-mono">
							{secretReveal.webhookSecret}
						</code>
						<button
							type="button"
							class="clay-button-secondary px-3 py-2"
							onclick={() => copyText('sec', secretReveal?.webhookSecret ?? '')}
						>
							{#if copiedTag === 'sec'}
								<Check size={14} />
							{:else}
								<Copy size={14} />
							{/if}
						</button>
					</div>
				</div>
			</div>

			<div class="flex justify-end gap-2 pt-2">
				<a
					href="/opsku/stacks/{encodeURIComponent(secretReveal.stackId)}"
					class="clay-button-secondary"
					onclick={() => (secretReveal = null)}
				>
					<span>Buka Halaman Stack</span>
				</a>
				<button type="button" class="clay-button-primary" onclick={() => (secretReveal = null)}>
					Selesai
				</button>
			</div>
		</div>
	</div>
{/if}

<StepUpModal bind:open={stepUpOpen} totpEnabled={data.totpEnabled} onVerified={onStepUpVerified} />
