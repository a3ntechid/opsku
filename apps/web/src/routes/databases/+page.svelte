<script lang="ts">
	import { onMount } from 'svelte';
	import {
		Database,
		Plus,
		Play,
		RotateCcw,
		CalendarClock,
		Trash2,
		ShieldAlert,
		CheckCircle2,
		Lock,
		HardDrive,
		Unlock,
		X,
		RefreshCw,
		AlertTriangle
	} from '@lucide/svelte';
	import {
		api,
		ApiError,
		setCsrfToken,
		type AuthMeResponse,
		type BackupArtifactSummary,
		type BackupRestoreSummary,
		type BackupScheduleSummary,
		type ManagedDatabaseSummary,
		type NodeSummary
	} from '$lib/api';
	import ChoiceCards from '$lib/components/ChoiceCards.svelte';
	import StepUpModal from '$lib/components/StepUpModal.svelte';

	let { data } = $props();
	let role = $derived(data.user?.role ?? 'viewer');
	let canWrite = $derived(role === 'operator' || role === 'admin');

	let databases = $state<ManagedDatabaseSummary[]>([]);
	let schedules = $state<BackupScheduleSummary[]>([]);
	let nodes = $state<NodeSummary[]>([]);
	let loading = $state(true);
	let err = $state('');
	let notice = $state('');

	// Selected DB artifacts & restore history panel
	let selectedDbId = $state<string | null>(null);
	let artifacts = $state<BackupArtifactSummary[]>([]);
	let restores = $state<BackupRestoreSummary[]>([]);
	let artifactsLoading = $state(false);
	let artifactsErr = $state('');

	// Step-up modal state
	let stepUpOpen = $state(false);
	let pendingAfterStepUp: (() => void | Promise<void>) | null = null;

	// Provision DB modal state
	let provOpen = $state(false);
	let provNodeId = $state('');
	let provName = $state('');
	let provEngine = $state<'postgres' | 'mysql' | 'redis'>('postgres');
	let provVersion = $state('17-alpine');
	let provPort = $state(5432);
	let provDbName = $state('');
	let provUser = $state('');
	let provPass = $state('');
	let provRedisAof = $state(false);
	let provApprovalId = $state('');
	let provBusy = $state(false);
	let provErr = $state('');

	// Backup Now modal state
	let bakOpen = $state(false);
	let bakDb = $state<ManagedDatabaseSummary | null>(null);
	let bakOutputDir = $state('');
	let bakUseS3 = $state(false);
	let bakS3Endpoint = $state('');
	let bakS3Bucket = $state('');
	let bakS3Region = $state('auto');
	let bakS3Prefix = $state('');
	let bakS3AccessKey = $state('');
	let bakS3SecretKey = $state('');
	let bakApprovalId = $state('');
	let bakBusy = $state(false);
	let bakErr = $state('');

	// Verified Restore modal state
	let rstOpen = $state(false);
	let rstDb = $state<ManagedDatabaseSummary | null>(null);
	let rstArtifactId = $state('');
	let rstSentinelQuery = $state('');
	let rstSentinelKey = $state('');
	let rstSentinelExpected = $state('');
	let rstUseS3 = $state(false);
	let rstS3Endpoint = $state('');
	let rstS3Bucket = $state('');
	let rstS3Region = $state('auto');
	let rstS3AccessKey = $state('');
	let rstS3SecretKey = $state('');
	let rstApprovalId = $state('');
	let rstBusy = $state(false);
	let rstErr = $state('');

	// Schedule modal state
	let schedOpen = $state(false);
	let schedNodeId = $state('');
	let schedDbId = $state('');
	let schedName = $state('');
	let schedIntervalPreset = $state<'300' | '3600' | '86400'>('3600');
	let schedCustomInterval = $state(3600);
	let schedEngine = $state<'postgres' | 'mysql' | 'redis' | 'directory'>('postgres');
	let schedTarget = $state('');
	let schedOutputDir = $state('');
	let schedApprovalId = $state('');
	let schedBusy = $state(false);
	let schedErr = $state('');

	// Inline confirmation states (no window.confirm)
	let confirmDeleteSchedId = $state<string | null>(null);
	let confirmUnblockDbId = $state<string | null>(null);
	let actionBusyId = $state<string | null>(null);

	const ENGINE_OPTIONS = [
		{ value: 'postgres', label: 'PostgreSQL', description: 'Loopback SQL + pg_dump' },
		{ value: 'mysql', label: 'MySQL', description: 'Loopback SQL + mysqldump' },
		{ value: 'redis', label: 'Redis RDB', description: 'RDB wajib; mode AOF ditolak' }
	];

	const SCHEDULE_ENGINE_OPTIONS = [
		{ value: 'postgres', label: 'PostgreSQL', description: 'Snapshot database' },
		{ value: 'mysql', label: 'MySQL', description: 'Snapshot database' },
		{ value: 'redis', label: 'Redis RDB', description: 'Snapshot RDB terverifikasi' },
		{ value: 'directory', label: 'Directory', description: 'Arsip .tar.gz path host' }
	];

	const INTERVAL_OPTIONS = [
		{ value: '300', label: '5 Menit', description: '300 detik (minimum)' },
		{ value: '3600', label: 'Per Jam', description: '3600 detik' },
		{ value: '86400', label: 'Harian', description: '86400 detik' }
	];

	let versionOptions = $derived.by(() => {
		if (provEngine === 'postgres') {
			return [
				{ value: '17-alpine', label: '17-alpine', description: 'Pinned Postgres 17' },
				{ value: '16-alpine', label: '16-alpine', description: 'Pinned Postgres 16' },
				{ value: '17.2-alpine', label: '17.2-alpine', description: 'Exact minor tag' }
			];
		}
		if (provEngine === 'mysql') {
			return [
				{ value: '8.4', label: '8.4 LTS', description: 'Pinned MySQL 8.4' },
				{ value: '8.0', label: '8.0', description: 'Pinned MySQL 8.0' },
				{ value: '8.4.3', label: '8.4.3', description: 'Exact patch tag' }
			];
		}
		return [
			{ value: '7-alpine', label: '7-alpine', description: 'Pinned Redis 7' },
			{ value: '7.4-alpine', label: '7.4-alpine', description: 'Pinned Redis 7.4' },
			{ value: '7.2-alpine', label: '7.2-alpine', description: 'Pinned Redis 7.2' }
		];
	});

	let activeNodes = $derived(nodes.filter((n) => !n.revoked_at));
	let nodeOptions = $derived(
		activeNodes.map((n) => ({
			value: n.id,
			label: n.name,
			description: `${n.env} · ${n.status}`
		}))
	);

	let selectedDb = $derived(databases.find((d) => d.id === selectedDbId) ?? null);
	let ownedVerifiedArtifacts = $derived(
		artifacts.filter((a) => !a.quarantined && a.gzip_verified && a.database_id === selectedDbId)
	);
	let artifactOptions = $derived(
		ownedVerifiedArtifacts.map((a) => ({
			value: a.id,
			label: `${a.sha256.slice(0, 12)}… (${formatBytes(a.bytes)})`,
			description: `${fmtTime(a.created_at)}${a.s3_bucket ? ` · S3 ${a.s3_bucket}` : ' · Lokal'}`
		}))
	);

	let schedDbOptions = $derived([
		{ value: '', label: 'Target Custom / Direktori', description: 'Tanpa relasi database terkelola' },
		...databases.map((d) => ({
			value: d.id,
			label: d.name,
			description: `${d.engine}:${d.port} (${d.node_name})`
		}))
	]);

	function portal(node: HTMLElement) {
		document.body.appendChild(node);
		return {
			destroy() {
				node.remove();
			}
		};
	}

	function onKeydown(e: KeyboardEvent) {
		if (e.key !== 'Escape') return;
		if (rstOpen) {
			rstOpen = false;
			rstErr = '';
		} else if (bakOpen) {
			bakOpen = false;
			bakErr = '';
		} else if (schedOpen) {
			schedOpen = false;
			schedErr = '';
		} else if (provOpen) {
			provOpen = false;
			provErr = '';
		}
	}

	function fmtTime(sec: number | null): string {
		if (!sec) return '—';
		return new Date(sec * 1000).toLocaleString('id-ID', {
			dateStyle: 'medium',
			timeStyle: 'short'
		});
	}

	function formatBytes(b: number): string {
		if (b < 1024) return `${b} B`;
		if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
		return `${(b / (1024 * 1024)).toFixed(2)} MB`;
	}

	function statusPillClass(status: string): string {
		if (status === 'running' || status === 'succeeded') return 'status-ok';
		if (status === 'provisioning' || status === 'queued') return 'bg-elevated text-foreground';
		if (status === 'awaiting_approval') return 'status-warn';
		return 'status-danger';
	}

	function freshKey(prefix: string): string {
		const rand =
			typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
				? crypto.randomUUID()
				: `${Date.now()}-${Math.random().toString(16).slice(2)}`;
		return `${prefix}-${rand}`;
	}

	async function loadAll() {
		loading = true;
		err = '';
		try {
			const [dbRes, schedRes, nodeRes] = await Promise.all([
				api<{ databases: ManagedDatabaseSummary[] }>('/databases'),
				api<{ schedules: BackupScheduleSummary[] }>('/backups/schedules'),
				api<{ nodes: NodeSummary[] }>('/nodes')
			]);
			databases = dbRes.databases ?? [];
			schedules = schedRes.schedules ?? [];
			nodes = nodeRes.nodes ?? [];
			if (selectedDbId && !databases.some((d) => d.id === selectedDbId)) {
				selectedDbId = null;
				artifacts = [];
				restores = [];
			}
			if (!selectedDbId && databases.length > 0) {
				await selectDatabase(databases[0].id);
			} else if (selectedDbId) {
				await loadArtifacts(selectedDbId);
			}
		} catch (e) {
			err = e instanceof ApiError ? e.message : 'Gagal memuat inventaris database & backup.';
		} finally {
			loading = false;
		}
	}

	async function loadArtifacts(dbId: string) {
		artifactsLoading = true;
		artifactsErr = '';
		try {
			const res = await api<{
				artifacts: BackupArtifactSummary[];
				restores: BackupRestoreSummary[];
			}>(`/databases/${encodeURIComponent(dbId)}/artifacts`);
			artifacts = res.artifacts ?? [];
			restores = res.restores ?? [];
		} catch (e) {
			artifactsErr = e instanceof ApiError ? e.message : 'Gagal memuat artefak backup.';
		} finally {
			artifactsLoading = false;
		}
	}

	async function selectDatabase(dbId: string) {
		selectedDbId = dbId;
		await loadArtifacts(dbId);
	}

	onMount(async () => {
		try {
			const me = await api<AuthMeResponse>('/auth/me');
			setCsrfToken(me.csrf);
		} catch {
			// Redirects via +layout.ts / hooks if unauthenticated
		}
		await loadAll();
	});

	function openProvisionModal() {
		provNodeId = activeNodes[0]?.id ?? '';
		provName = '';
		provEngine = 'postgres';
		provVersion = '17-alpine';
		provPort = 5432;
		provDbName = '';
		provUser = '';
		provPass = '';
		provRedisAof = false;
		provApprovalId = '';
		provErr = '';
		provOpen = true;
	}

	$effect(() => {
		if (provEngine === 'postgres' && !provVersion.startsWith('1')) {
			provVersion = '17-alpine';
			if (provPort === 3306 || provPort === 6379) provPort = 5432;
		} else if (provEngine === 'mysql' && !provVersion.startsWith('8')) {
			provVersion = '8.4';
			if (provPort === 5432 || provPort === 6379) provPort = 3306;
		} else if (provEngine === 'redis' && !provVersion.startsWith('7')) {
			provVersion = '7-alpine';
			if (provPort === 5432 || provPort === 3306) provPort = 6379;
		}
	});

	async function submitProvision(e: SubmitEvent) {
		e.preventDefault();
		if (provBusy) return;
		provErr = '';
		if (!provNodeId) {
			provErr = 'Pilih node aktif terlebih dahulu.';
			return;
		}
		provBusy = true;
		try {
			const res = await api<{
				database_id: string;
				host: string;
				port: number;
				job_id: string;
				request_id: string | null;
			}>('/databases', {
				method: 'POST',
				body: JSON.stringify({
					node_id: provNodeId,
					name: provName.trim(),
					engine: provEngine,
					version: provVersion.trim(),
					port: Number(provPort),
					database_name: provDbName.trim() || undefined,
					username: provUser.trim() || undefined,
					password: provPass.trim() || undefined,
					redis_appendonly: provEngine === 'redis' ? provRedisAof : undefined,
					approval_id: provApprovalId.trim() || undefined,
					idempotency_key: freshKey('db-prov')
				})
			});
			provPass = '';
			provOpen = false;
			notice = res.request_id
				? `Database didaftarkan dengan antrean approval prod (${res.request_id}).`
				: `Provisioning database di ${res.host}:${res.port} sedang berjalan (job ${res.job_id.slice(0, 8)}).`;
			selectedDbId = res.database_id;
			await loadAll();
		} catch (e) {
			if (e instanceof ApiError && e.code === 'STEP_UP_REQUIRED') {
				pendingAfterStepUp = () => {
					provOpen = true;
				};
				stepUpOpen = true;
				return;
			}
			provErr = e instanceof ApiError ? e.message : 'Gagal membuat database terkelola.';
		} finally {
			provBusy = false;
		}
	}

	function openBackupModal(db: ManagedDatabaseSummary) {
		bakDb = db;
		bakOutputDir = '';
		bakUseS3 = false;
		bakS3Endpoint = '';
		bakS3Bucket = '';
		bakS3Region = 'auto';
		bakS3Prefix = '';
		bakS3AccessKey = '';
		bakS3SecretKey = '';
		bakApprovalId = '';
		bakErr = '';
		bakOpen = true;
	}

	async function submitBackupNow(e: SubmitEvent) {
		e.preventDefault();
		if (bakBusy || !bakDb) return;
		bakErr = '';
		bakBusy = true;
		try {
			const s3Payload = bakUseS3
				? {
						endpoint: bakS3Endpoint.trim(),
						bucket: bakS3Bucket.trim(),
						region: bakS3Region.trim() || 'auto',
						prefix: bakS3Prefix.trim() || undefined,
						access_key_id: bakS3AccessKey.trim(),
						secret_access_key: bakS3SecretKey.trim()
					}
				: undefined;
			const res = await api<{ run_id: string; job_id: string; status: string; request_id: string | null }>(
				`/databases/${encodeURIComponent(bakDb.id)}/backup-now`,
				{
					method: 'POST',
					body: JSON.stringify({
						output_dir: bakOutputDir.trim() || undefined,
						s3: s3Payload,
						approval_id: bakApprovalId.trim() || undefined,
						idempotency_key: freshKey('bak-now')
					})
				}
			);
			bakS3SecretKey = '';
			bakS3AccessKey = '';
			bakOpen = false;
			notice = res.request_id
				? `Backup produksi menunggu approval (${res.request_id}).`
				: `Job backup (${res.job_id.slice(0, 8)}) dikirim untuk ${bakDb.name}.`;
			selectedDbId = bakDb.id;
			await loadAll();
		} catch (e) {
			if (e instanceof ApiError && e.code === 'STEP_UP_REQUIRED') {
				pendingAfterStepUp = () => {
					bakOpen = true;
				};
				stepUpOpen = true;
				return;
			}
			bakErr = e instanceof ApiError ? e.message : 'Gagal memulai backup database.';
		} finally {
			bakBusy = false;
		}
	}

	async function openRestoreModal(db: ManagedDatabaseSummary, preselectedArtId?: string) {
		if (selectedDbId !== db.id) {
			await selectDatabase(db.id);
		}
		rstDb = db;
		const verified = artifacts.filter(
			(a) => !a.quarantined && a.gzip_verified && a.database_id === db.id
		);
		rstArtifactId = preselectedArtId ?? verified[0]?.id ?? '';
		rstSentinelQuery = '';
		rstSentinelKey = '';
		rstSentinelExpected = '';
		rstUseS3 = false;
		rstS3Endpoint = '';
		rstS3Bucket = '';
		rstS3Region = 'auto';
		rstS3AccessKey = '';
		rstS3SecretKey = '';
		rstApprovalId = '';
		rstErr = '';
		rstOpen = true;
	}

	async function submitRestore(e: SubmitEvent) {
		e.preventDefault();
		if (rstBusy || !rstDb) return;
		rstErr = '';
		if (!rstArtifactId) {
			rstErr = 'Pilih artefak backup terverifikasi milik database target.';
			return;
		}
		rstBusy = true;
		try {
			const s3Payload = rstUseS3
				? {
						endpoint: rstS3Endpoint.trim(),
						bucket: rstS3Bucket.trim(),
						region: rstS3Region.trim() || 'auto',
						access_key_id: rstS3AccessKey.trim(),
						secret_access_key: rstS3SecretKey.trim()
					}
				: undefined;
			const res = await api<{
				restore_id: string;
				job_id: string;
				status: string;
				request_id: string | null;
			}>(`/databases/${encodeURIComponent(rstDb.id)}/restore`, {
				method: 'POST',
				body: JSON.stringify({
					artifact_id: rstArtifactId,
					pre_restore_snapshot: true,
					sentinel_query: rstSentinelQuery.trim() || undefined,
					sentinel_key: rstSentinelKey.trim() || undefined,
					expected_sentinel_value: rstSentinelExpected.trim() || undefined,
					s3: s3Payload,
					approval_id: rstApprovalId.trim() || undefined,
					idempotency_key: freshKey('db-rst')
				})
			});
			rstS3SecretKey = '';
			rstS3AccessKey = '';
			rstOpen = false;
			notice = res.request_id
				? `Restore produksi menunggu approval admin (${res.request_id}).`
				: `Restore terverifikasi (${res.job_id.slice(0, 8)}) dijalankan dengan pre-restore snapshot otomatis.`;
			await loadAll();
		} catch (e) {
			if (e instanceof ApiError && e.code === 'STEP_UP_REQUIRED') {
				pendingAfterStepUp = () => {
					rstOpen = true;
				};
				stepUpOpen = true;
				return;
			}
			rstErr = e instanceof ApiError ? e.message : 'Gagal menjalankan restore database.';
		} finally {
			rstBusy = false;
		}
	}

	async function confirmUnblock(db: ManagedDatabaseSummary) {
		if (actionBusyId) return;
		actionBusyId = db.id;
		err = '';
		try {
			await api(`/databases/${encodeURIComponent(db.id)}/unblock`, {
				method: 'POST',
				body: JSON.stringify({ reason: 'Rekonsiliasi operator via konsol Databases' })
			});
			confirmUnblockDbId = null;
			notice = `Status restore_blocked pada ${db.name} telah dibuka kembali.`;
			await loadAll();
		} catch (e) {
			if (e instanceof ApiError && e.code === 'STEP_UP_REQUIRED') {
				pendingAfterStepUp = () => confirmUnblock(db);
				stepUpOpen = true;
				return;
			}
			err = e instanceof ApiError ? e.message : 'Gagal membuka kunci restore database.';
		} finally {
			actionBusyId = null;
		}
	}

	function openScheduleModal() {
		schedNodeId = activeNodes[0]?.id ?? '';
		schedDbId = '';
		schedName = '';
		schedIntervalPreset = '3600';
		schedCustomInterval = 3600;
		schedEngine = 'postgres';
		schedTarget = '';
		schedOutputDir = '';
		schedApprovalId = '';
		schedErr = '';
		schedOpen = true;
	}

	$effect(() => {
		schedCustomInterval = Number(schedIntervalPreset);
	});

	async function submitSchedule(e: SubmitEvent) {
		e.preventDefault();
		if (schedBusy) return;
		schedErr = '';
		const chosenDb = databases.find((d) => d.id === schedDbId) ?? null;
		const effNodeId = chosenDb ? chosenDb.node_id : schedNodeId;
		if (!effNodeId) {
			schedErr = 'Pilih node atau database target.';
			return;
		}
		if (!chosenDb && !schedTarget.trim()) {
			schedErr = 'Masukkan target container atau path direktori.';
			return;
		}
		schedBusy = true;
		try {
			const params: Record<string, unknown> = chosenDb
				? {
						engine: chosenDb.engine,
						target: chosenDb.container_name,
						output_dir: schedOutputDir.trim() || 'auto'
					}
				: {
						engine: schedEngine,
						target: schedTarget.trim(),
						output_dir: schedOutputDir.trim() || 'auto'
					};
			await api('/backups/schedules', {
				method: 'POST',
				body: JSON.stringify({
					node_id: effNodeId,
					database_id: chosenDb ? chosenDb.id : undefined,
					name: schedName.trim(),
					interval_secs: Number(schedCustomInterval),
					params,
					approval_id: schedApprovalId.trim() || undefined
				})
			});
			schedOpen = false;
			notice = `Jadwal backup "${schedName.trim()}" aktif dan terenkripsi.`;
			await loadAll();
		} catch (e) {
			if (e instanceof ApiError && e.code === 'STEP_UP_REQUIRED') {
				pendingAfterStepUp = () => {
					schedOpen = true;
				};
				stepUpOpen = true;
				return;
			}
			schedErr = e instanceof ApiError ? e.message : 'Gagal membuat jadwal backup.';
		} finally {
			schedBusy = false;
		}
	}

	async function removeSchedule(schedId: string) {
		if (actionBusyId) return;
		actionBusyId = schedId;
		err = '';
		try {
			await api(`/backups/schedules/${encodeURIComponent(schedId)}`, { method: 'DELETE' });
			confirmDeleteSchedId = null;
			notice = 'Jadwal backup berhasil dihapus.';
			await loadAll();
		} catch (e) {
			if (e instanceof ApiError && e.code === 'STEP_UP_REQUIRED') {
				pendingAfterStepUp = () => removeSchedule(schedId);
				stepUpOpen = true;
				return;
			}
			err = e instanceof ApiError ? e.message : 'Gagal menghapus jadwal backup.';
		} finally {
			actionBusyId = null;
		}
	}
</script>

<svelte:head>
	<title>Managed Databases &amp; Backups — OpsKu</title>
</svelte:head>

<svelte:window onkeydown={onKeydown} />

<div class="space-y-6">
	<div class="flex flex-wrap items-start justify-between gap-4">
		<div>
			<h1 class="font-display text-2xl font-bold text-foreground sm:text-3xl">
				Managed Databases &amp; Backups
			</h1>
			<p class="text-sm text-muted-foreground">
				Database loopback terisolasi (127.0.0.1), jadwal snapshot terenkripsi, artefak gzip/SHA-256 &amp; pemulihan aman.
			</p>
		</div>
		<div class="flex flex-wrap gap-2">
			<button type="button" class="clay-button-secondary" onclick={loadAll}>
				<RefreshCw size={15} />
				<span>Muat Ulang</span>
			</button>
			{#if canWrite}
				<button type="button" class="clay-button-secondary" onclick={openScheduleModal}>
					<CalendarClock size={15} />
					<span>Buat Jadwal</span>
				</button>
				<button type="button" class="clay-button-primary" onclick={openProvisionModal}>
					<Plus size={15} />
					<span>Tambah Database</span>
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

	<!-- Databases Inventory -->
	<section class="space-y-3">
		<div class="flex items-center gap-2">
			<Database size={18} class="text-primary" />
			<h2 class="font-display text-lg font-bold text-foreground">Inventaris Database Terkelola</h2>
		</div>

		{#if loading}
			<div class="clay-card p-6 text-sm text-muted-foreground">Memuat database terkelola...</div>
		{:else if databases.length === 0}
			<div class="clay-card space-y-3 p-8 text-center">
				<Database size={28} class="mx-auto text-muted-foreground" />
				<div class="font-display text-base font-semibold text-foreground">
					Belum Ada Database Terkelola
				</div>
				<p class="mx-auto max-w-md text-sm text-muted-foreground">
					Provision PostgreSQL, MySQL, atau Redis (RDB mode) terikat strictly di 127.0.0.1 pada node Anda.
				</p>
			</div>
		{:else}
			<div class="grid gap-4 md:grid-cols-2">
				{#each databases as db (db.id)}
					{@const isSelected = selectedDbId === db.id}
					<article
						class="clay-card flex flex-col justify-between gap-4 p-5 {isSelected
							? 'ring-2 ring-primary'
							: ''}"
					>
						<div class="space-y-2.5">
							<div class="flex flex-wrap items-center justify-between gap-2">
								<div class="flex items-center gap-2">
									<span class="font-display text-base font-bold text-foreground">{db.name}</span>
									<span class="rounded-full bg-elevated px-2.5 py-0.5 font-mono text-xs text-muted-foreground">
										{db.engine}:{db.version}
									</span>
								</div>
								<span
									class="rounded-full px-2.5 py-0.5 text-xs font-semibold {statusPillClass(
										db.status
									)}"
								>
									{db.status}
								</span>
							</div>

							<div class="grid grid-cols-2 gap-2 rounded-2xl bg-elevated px-3.5 py-2.5 text-xs">
								<div>
									<div class="text-muted-foreground">Bind Loopback</div>
									<div class="font-mono font-semibold text-foreground">{db.host}:{db.port}</div>
								</div>
								<div>
									<div class="text-muted-foreground">Node · Env</div>
									<div class="font-semibold text-foreground">{db.node_name} · {db.env}</div>
								</div>
								<div>
									<div class="text-muted-foreground">Container</div>
									<div class="truncate font-mono text-foreground">{db.container_name}</div>
								</div>
								<div>
									<div class="text-muted-foreground">Artefak Terverifikasi</div>
									<div class="font-semibold text-foreground">{db.artifact_count} file</div>
								</div>
							</div>

							{#if db.status === 'restore_blocked'}
								<div class="status-danger space-y-2 rounded-2xl px-3.5 py-2.5 text-xs">
									<div class="flex items-center gap-1.5 font-semibold">
										<AlertTriangle size={14} />
										<span>Restore Diblokir Hingga Rekonsiliasi</span>
									</div>
									<p>{db.blocked_reason ?? 'Restore sebelumnya gagal atau terputus.'}</p>
									{#if canWrite}
										{#if confirmUnblockDbId === db.id}
											<div class="flex flex-wrap items-center gap-2 pt-1">
												<button
													type="button"
													class="clay-button-primary px-3 py-1.5 text-xs"
													disabled={actionBusyId === db.id}
													onclick={() => confirmUnblock(db)}
												>
													Konfirmasi Buka Blokir
												</button>
												<button
													type="button"
													class="clay-button-secondary px-3 py-1.5 text-xs"
													onclick={() => (confirmUnblockDbId = null)}
												>
													Batal
												</button>
											</div>
										{:else}
											<button
												type="button"
												class="clay-button-secondary px-3 py-1.5 text-xs"
												onclick={() => (confirmUnblockDbId = db.id)}
											>
												<Unlock size={13} />
												<span>Unblock Restore</span>
											</button>
										{/if}
									{/if}
								</div>
							{/if}

							<div class="flex flex-wrap items-center gap-4 text-xs text-muted-foreground">
								<span>Backup akhir: {fmtTime(db.last_backup_at)}</span>
								<span>Restore akhir: {fmtTime(db.last_restore_at)}</span>
							</div>
						</div>

						<div class="flex flex-wrap gap-2 border-t border-border pt-3">
							<button
								type="button"
								class="clay-button-secondary flex-1 px-3 py-2 text-xs"
								onclick={() => selectDatabase(db.id)}
							>
								<HardDrive size={14} />
								<span>Artefak ({db.artifact_count})</span>
							</button>
							{#if canWrite}
								<button
									type="button"
									class="clay-button-secondary flex-1 px-3 py-2 text-xs"
									onclick={() => openBackupModal(db)}
								>
									<Play size={14} />
									<span>Backup Sekarang</span>
								</button>
								<button
									type="button"
									class="clay-button-primary flex-1 px-3 py-2 text-xs"
									disabled={db.status === 'restore_blocked' || db.artifact_count === 0}
									onclick={() => openRestoreModal(db)}
								>
									<RotateCcw size={14} />
									<span>Restore</span>
								</button>
							{/if}
						</div>
					</article>
				{/each}
			</div>
		{/if}
	</section>

	<!-- Artifacts & Restore Audit Panel -->
	{#if selectedDb}
		<section class="clay-card space-y-4 p-5 sm:p-6">
			<div class="flex flex-wrap items-center justify-between gap-3">
				<div>
					<h2 class="font-display text-lg font-bold text-foreground">
						Artefak &amp; Riwayat Restore — {selectedDb.name}
					</h2>
					<p class="text-xs text-muted-foreground">
						Hanya artefak milik database ini yang dapat digunakan untuk restore terverifikasi.
					</p>
				</div>
				{#if canWrite && ownedVerifiedArtifacts.length > 0 && selectedDb.status !== 'restore_blocked'}
					<button
						type="button"
						class="clay-button-primary px-3.5 py-2 text-xs"
						onclick={() => openRestoreModal(selectedDb)}
					>
						<RotateCcw size={14} />
						<span>Restore dari Artefak Terpilih</span>
					</button>
				{/if}
			</div>

			{#if artifactsErr}
				<div class="status-danger rounded-2xl px-3 py-2 text-xs">{artifactsErr}</div>
			{:else if artifactsLoading}
				<div class="text-sm text-muted-foreground">Memuat daftar artefak...</div>
			{:else if artifacts.length === 0}
				<div class="rounded-2xl bg-elevated px-4 py-4 text-xs text-muted-foreground">
					Belum ada artefak backup terverifikasi untuk {selectedDb.name}. Jalankan Backup Sekarang untuk membuat snapshot gzip + SHA-256 pertama.
				</div>
			{:else}
				<div class="space-y-2.5">
					{#each artifacts as art (art.id)}
						<div class="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-border bg-elevated px-4 py-3 text-xs">
							<div class="min-w-0 space-y-1">
								<div class="flex flex-wrap items-center gap-2">
									<span class="font-mono font-semibold text-foreground">
										SHA-256: {art.sha256.slice(0, 16)}…
									</span>
									<span class="rounded-full bg-card px-2 py-0.5 text-muted-foreground">
										{formatBytes(art.bytes)}
									</span>
									{#if art.gzip_verified}
										<span class="status-ok rounded-full px-2 py-0.5 font-medium">gzip -t OK</span>
									{/if}
									{#if art.engine_verified}
										<span class="status-ok rounded-full px-2 py-0.5 font-medium">Engine OK</span>
									{/if}
									{#if art.s3_bucket && art.s3_key}
										<span class="rounded-full bg-card px-2 py-0.5 font-mono text-foreground">
											S3: {art.s3_bucket}/{art.s3_key}
										</span>
									{/if}
									{#if art.quarantined}
										<span class="status-danger rounded-full px-2 py-0.5 font-semibold">
											Quarantined
										</span>
									{/if}
								</div>
								<div class="truncate font-mono text-muted-foreground">{art.local_path}</div>
								<div class="text-muted-foreground">
									Dibuat oleh {art.created_by} · {fmtTime(art.created_at)}
								</div>
							</div>
							{#if canWrite && !art.quarantined && art.gzip_verified && selectedDb.status !== 'restore_blocked'}
								<button
									type="button"
									class="clay-button-secondary px-3 py-1.5 text-xs"
									onclick={() => openRestoreModal(selectedDb, art.id)}
								>
									<RotateCcw size={13} />
									<span>Restore Ini</span>
								</button>
							{/if}
						</div>
					{/each}
				</div>
			{/if}

			{#if restores.length > 0}
				<div class="space-y-2 border-t border-border pt-4">
					<h3 class="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
						Riwayat Pemulihan Terkini
					</h3>
					<div class="space-y-1.5">
						{#each restores.slice(0, 5) as rst (rst.id)}
							<div class="flex flex-wrap items-center justify-between gap-2 rounded-xl bg-elevated px-3 py-2 text-xs">
								<div class="flex flex-wrap items-center gap-2">
									<span class="rounded-full px-2 py-0.5 font-semibold {statusPillClass(rst.status)}">
										{rst.status}
									</span>
									<span class="font-mono text-muted-foreground">
										Artefak {rst.artifact_id.slice(0, 8)}
									</span>
									{#if rst.sentinel_verified}
										<span class="text-foreground">· Sentinel terverifikasi</span>
									{/if}
									{#if rst.error_message}
										<span class="text-destructive">· {rst.error_message}</span>
									{/if}
								</div>
								<span class="text-muted-foreground">{fmtTime(rst.created_at)}</span>
							</div>
						{/each}
					</div>
				</div>
			{/if}
		</section>
	{/if}

	<!-- Schedules Inventory -->
	<section class="clay-card space-y-4 p-5 sm:p-6">
		<div class="flex flex-wrap items-center justify-between gap-2">
			<div class="flex items-center gap-2">
				<CalendarClock size={18} class="text-primary" />
				<h2 class="font-display text-lg font-bold text-foreground">Jadwal Backup Terenkripsi</h2>
			</div>
			<span class="text-xs text-muted-foreground">{schedules.length} jadwal terdaftar</span>
		</div>

		{#if schedules.length === 0}
			<div class="rounded-2xl bg-elevated px-4 py-4 text-xs text-muted-foreground">
				Belum ada jadwal backup otomatis.
			</div>
		{:else}
			<div class="space-y-2.5">
				{#each schedules as sch (sch.id)}
					<div class="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-border bg-elevated px-4 py-3 text-xs">
						<div class="min-w-0 space-y-1">
							<div class="flex flex-wrap items-center gap-2">
								<span class="font-semibold text-foreground">{sch.name}</span>
								<span class="rounded-full bg-card px-2 py-0.5 font-mono text-muted-foreground">
									Setiap {sch.interval_secs}s
								</span>
								{#if sch.backfill_status === 'quarantined'}
									<span class="status-danger rounded-full px-2 py-0.5 font-semibold">
										Quarantined
									</span>
								{:else if sch.enabled}
									<span class="status-ok rounded-full px-2 py-0.5 font-medium">Aktif</span>
								{:else}
									<span class="rounded-full bg-card px-2 py-0.5 text-muted-foreground">
										Nonaktif
									</span>
								{/if}
								{#if sch.last_status}
									<span class="rounded-full bg-card px-2 py-0.5 text-muted-foreground">
										Terakhir: {sch.last_status}
									</span>
								{/if}
							</div>
							{#if sch.quarantine_reason}
								<div class="text-destructive">Alasan karantina: {sch.quarantine_reason}</div>
							{/if}
							<div class="text-muted-foreground">
								Jadwal berikutnya: {sch.next_run_at} · Backfill: {sch.backfill_status}
							</div>
						</div>

						{#if canWrite}
							{#if confirmDeleteSchedId === sch.id}
								<div class="flex items-center gap-2">
									<button
										type="button"
										class="clay-button-primary px-3 py-1.5 text-xs"
										disabled={actionBusyId === sch.id}
										onclick={() => removeSchedule(sch.id)}
									>
										Ya, Hapus
									</button>
									<button
										type="button"
										class="clay-button-secondary px-3 py-1.5 text-xs"
										onclick={() => (confirmDeleteSchedId = null)}
									>
										Batal
									</button>
								</div>
							{:else}
								<button
									type="button"
									class="clay-button-secondary px-3 py-1.5 text-xs"
									aria-label="Hapus jadwal {sch.name}"
									onclick={() => (confirmDeleteSchedId = sch.id)}
								>
									<Trash2 size={13} />
									<span>Hapus</span>
								</button>
							{/if}
						{/if}
					</div>
				{/each}
			</div>
		{/if}
	</section>
</div>

<!-- Provision Managed Database Modal -->
{#if provOpen}
	<div
		use:portal
		class="fixed inset-0 z-50 flex items-center justify-center overflow-y-auto bg-black/50 p-4 backdrop-blur-sm"
		role="dialog"
		aria-modal="true"
		aria-labelledby="prov-db-title"
	>
		<div class="clay-card my-auto w-full max-w-2xl space-y-4 p-6">
			<div class="flex items-center justify-between">
				<div class="flex items-center gap-2">
					<Database size={18} class="text-primary" />
					<h2 id="prov-db-title" class="font-display text-lg font-bold text-foreground">
						Provision Database Terkelola
					</h2>
				</div>
				<button
					type="button"
					class="clay-button-secondary p-2"
					aria-label="Tutup modal provision database"
					onclick={() => (provOpen = false)}
				>
					<X size={16} />
				</button>
			</div>

			{#if provErr}
				<div class="status-danger rounded-2xl px-3 py-2 text-xs">{provErr}</div>
			{/if}

			<form onsubmit={submitProvision} class="space-y-4">
				<div class="space-y-1.5">
					<span class="text-sm font-medium text-foreground">Node Host</span>
					{#if nodeOptions.length === 0}
						<div class="status-warn rounded-2xl px-3 py-2 text-xs">
							Belum ada node aktif terhubung. Enroll node di menu Servers terlebih dahulu.
						</div>
					{:else}
						<ChoiceCards label="Node Host" options={nodeOptions} bind:value={provNodeId} columns="sm:grid-cols-2" />
					{/if}
				</div>

				<div class="space-y-1.5">
					<span class="text-sm font-medium text-foreground">Engine Database</span>
					<ChoiceCards label="Engine Database" options={ENGINE_OPTIONS} bind:value={provEngine} />
				</div>

				<div class="space-y-1.5">
					<span class="text-sm font-medium text-foreground">Pinned Version</span>
					<ChoiceCards label="Pinned Version" options={versionOptions} bind:value={provVersion} />
				</div>

				<div class="grid gap-3 sm:grid-cols-2">
					<label class="block space-y-1 text-sm">
						<span class="font-medium text-foreground">Nama Resource</span>
						<input
							type="text"
							required
							class="clay-input font-mono text-xs"
							bind:value={provName}
							placeholder="orders-pg"
						/>
					</label>
					<label class="block space-y-1 text-sm">
						<span class="font-medium text-foreground">Port Loopback (127.0.0.1)</span>
						<input
							type="number"
							min="1024"
							max="65535"
							required
							class="clay-input font-mono text-xs"
							bind:value={provPort}
						/>
					</label>
					{#if provEngine !== 'redis'}
						<label class="block space-y-1 text-sm">
							<span class="font-medium text-foreground">Nama Database (opsional)</span>
							<input
								type="text"
								class="clay-input font-mono text-xs"
								bind:value={provDbName}
								placeholder="app"
							/>
						</label>
						<label class="block space-y-1 text-sm">
							<span class="font-medium text-foreground">Username (opsional)</span>
							<input
								type="text"
								class="clay-input font-mono text-xs"
								bind:value={provUser}
								placeholder={provEngine === 'mysql' ? 'root' : 'opsku'}
							/>
						</label>
					{/if}
					<label class="block space-y-1 text-sm">
						<span class="font-medium text-foreground">Password (kosong = acak 256-bit)</span>
						<input
							type="password"
							class="clay-input font-mono text-xs"
							bind:value={provPass}
							placeholder="Disimpan dalam vault AES-256-GCM"
						/>
					</label>
					<label class="block space-y-1 text-sm">
						<span class="font-medium text-foreground">Approval ID (khusus node prod)</span>
						<input
							type="text"
							class="clay-input font-mono text-xs"
							bind:value={provApprovalId}
							placeholder="Opsional"
						/>
					</label>
				</div>

				{#if provEngine === 'redis'}
					<div class="flex items-center justify-between rounded-2xl bg-elevated px-4 py-2.5">
						<div>
							<div class="text-sm font-medium text-foreground">Aktifkan Mode AOF Redis</div>
							<div class="text-xs text-muted-foreground">
								Disarankan mati (mode RDB); mode AOF ditolak otomatis sebelum snapshot.
							</div>
						</div>
						<button
							type="button"
							role="switch"
							aria-checked={provRedisAof}
							aria-label="Redis AOF mode"
							onclick={() => (provRedisAof = !provRedisAof)}
							class="relative inline-flex h-7 w-12 shrink-0 items-center rounded-full transition {provRedisAof
								? 'bg-primary'
								: 'bg-border'}"
						>
							<span
								class="inline-block h-5 w-5 transform rounded-full bg-card transition {provRedisAof
									? 'translate-x-6'
									: 'translate-x-1'}"
							></span>
						</button>
					</div>
				{/if}

				<div class="flex justify-end gap-2 pt-2">
					<button type="button" class="clay-button-secondary" onclick={() => (provOpen = false)}>
						Batal
					</button>
					<button type="submit" class="clay-button-primary" disabled={provBusy}>
						<span>{provBusy ? 'Memproses...' : 'Provision Database'}</span>
					</button>
				</div>
			</form>
		</div>
	</div>
{/if}

<!-- Backup Now Modal -->
{#if bakOpen && bakDb}
	<div
		use:portal
		class="fixed inset-0 z-50 flex items-center justify-center overflow-y-auto bg-black/50 p-4 backdrop-blur-sm"
		role="dialog"
		aria-modal="true"
		aria-labelledby="bak-now-title"
	>
		<div class="clay-card my-auto w-full max-w-xl space-y-4 p-6">
			<div class="flex items-center justify-between">
				<div class="flex items-center gap-2">
					<HardDrive size={18} class="text-primary" />
					<h2 id="bak-now-title" class="font-display text-lg font-bold text-foreground">
						Backup Sekarang — {bakDb.name}
					</h2>
				</div>
				<button
					type="button"
					class="clay-button-secondary p-2"
					aria-label="Tutup modal backup"
					onclick={() => (bakOpen = false)}
				>
					<X size={16} />
				</button>
			</div>

			{#if bakErr}
				<div class="status-danger rounded-2xl px-3 py-2 text-xs">{bakErr}</div>
			{/if}

			<form onsubmit={submitBackupNow} class="space-y-4">
				<label class="block space-y-1 text-sm">
					<span class="font-medium text-foreground">Direktori Output Agen (opsional)</span>
					<input
						type="text"
						class="clay-input font-mono text-xs"
						bind:value={bakOutputDir}
						placeholder="Otomatis di backup_root agen"
					/>
				</label>

				<div class="flex items-center justify-between rounded-2xl bg-elevated px-4 py-2.5">
					<div>
						<div class="text-sm font-medium text-foreground">Unggah ke S3 / R2 (SigV4)</div>
						<div class="text-xs text-muted-foreground">
							Kredensial S3 dienkripsi sementara di memori saja untuk job ini.
						</div>
					</div>
					<button
						type="button"
						role="switch"
						aria-checked={bakUseS3}
						aria-label="Unggah S3"
						onclick={() => (bakUseS3 = !bakUseS3)}
						class="relative inline-flex h-7 w-12 shrink-0 items-center rounded-full transition {bakUseS3
							? 'bg-primary'
							: 'bg-border'}"
					>
						<span
							class="inline-block h-5 w-5 transform rounded-full bg-card transition {bakUseS3
								? 'translate-x-6'
								: 'translate-x-1'}"
						></span>
					</button>
				</div>

				{#if bakUseS3}
					<div class="grid gap-3 sm:grid-cols-2">
						<label class="block space-y-1 text-sm sm:col-span-2">
							<span class="font-medium text-foreground">S3 Endpoint URL</span>
							<input
								type="url"
								required
								class="clay-input font-mono text-xs"
								bind:value={bakS3Endpoint}
								placeholder="https://account.r2.cloudflarestorage.com"
							/>
						</label>
						<label class="block space-y-1 text-sm">
							<span class="font-medium text-foreground">Bucket</span>
							<input type="text" required class="clay-input font-mono text-xs" bind:value={bakS3Bucket} />
						</label>
						<label class="block space-y-1 text-sm">
							<span class="font-medium text-foreground">Region</span>
							<input type="text" required class="clay-input font-mono text-xs" bind:value={bakS3Region} />
						</label>
						<label class="block space-y-1 text-sm">
							<span class="font-medium text-foreground">Access Key ID</span>
							<input type="text" required class="clay-input font-mono text-xs" bind:value={bakS3AccessKey} />
						</label>
						<label class="block space-y-1 text-sm">
							<span class="font-medium text-foreground">Secret Access Key</span>
							<input type="password" required class="clay-input font-mono text-xs" bind:value={bakS3SecretKey} />
						</label>
					</div>
				{/if}

				{#if bakDb.env === 'prod'}
					<label class="block space-y-1 text-sm">
						<span class="font-medium text-foreground">Approval ID (opsional untuk langsung jalankan)</span>
						<input type="text" class="clay-input font-mono text-xs" bind:value={bakApprovalId} />
					</label>
				{/if}

				<div class="flex justify-end gap-2 pt-2">
					<button type="button" class="clay-button-secondary" onclick={() => (bakOpen = false)}>
						Batal
					</button>
					<button type="submit" class="clay-button-primary" disabled={bakBusy}>
						<span>{bakBusy ? 'Memulai...' : 'Mulai Backup Terverifikasi'}</span>
					</button>
				</div>
			</form>
		</div>
	</div>
{/if}

<!-- Verified Restore Modal -->
{#if rstOpen && rstDb}
	<div
		use:portal
		class="fixed inset-0 z-50 flex items-center justify-center overflow-y-auto bg-black/50 p-4 backdrop-blur-sm"
		role="dialog"
		aria-modal="true"
		aria-labelledby="rst-db-title"
	>
		<div class="clay-card my-auto w-full max-w-2xl space-y-4 p-6">
			<div class="flex items-center justify-between">
				<div class="flex items-center gap-2">
					<RotateCcw size={18} class="text-primary" />
					<h2 id="rst-db-title" class="font-display text-lg font-bold text-foreground">
						Restore Terverifikasi — {rstDb.name}
					</h2>
				</div>
				<button
					type="button"
					class="clay-button-secondary p-2"
					aria-label="Tutup modal restore"
					onclick={() => (rstOpen = false)}
				>
					<X size={16} />
				</button>
			</div>

			<div class="status-warn flex items-start gap-2 rounded-2xl px-3.5 py-2.5 text-xs">
				<Lock size={15} class="mt-0.5 shrink-0" />
				<span>
					Agen wajib memverifikasi SHA-256 + <code>gzip -t</code> dan membuat pre-restore snapshot sebelum menyentuh data live. Bila terputus, status terkunci menjadi <code>restore_blocked</code>.
				</span>
			</div>

			{#if rstErr}
				<div class="status-danger rounded-2xl px-3 py-2 text-xs">{rstErr}</div>
			{/if}

			<form onsubmit={submitRestore} class="space-y-4">
				<div class="space-y-1.5">
					<span class="text-sm font-medium text-foreground">Pilih Artefak Milik Database Ini</span>
					{#if artifactOptions.length === 0}
						<div class="status-danger rounded-2xl px-3 py-2 text-xs">
							Tidak ada artefak terverifikasi yang dimiliki oleh {rstDb.name}.
						</div>
					{:else}
						<ChoiceCards
							label="Artefak Backup"
							options={artifactOptions}
							bind:value={rstArtifactId}
							columns="sm:grid-cols-2"
						/>
					{/if}
				</div>

				<div class="grid gap-3 sm:grid-cols-2">
					{#if rstDb.engine === 'redis'}
						<label class="block space-y-1 text-sm">
							<span class="font-medium text-foreground">Redis Sentinel Key (opsional)</span>
							<input
								type="text"
								class="clay-input font-mono text-xs"
								bind:value={rstSentinelKey}
								placeholder="opsku:sentinel"
							/>
						</label>
					{:else}
						<label class="block space-y-1 text-sm">
							<span class="font-medium text-foreground">SQL Sentinel Query (opsional)</span>
							<input
								type="text"
								class="clay-input font-mono text-xs"
								bind:value={rstSentinelQuery}
								placeholder="SELECT 1;"
							/>
						</label>
					{/if}
					<label class="block space-y-1 text-sm">
						<span class="font-medium text-foreground">Nilai Sentinel Diharapkan (opsional)</span>
						<input
							type="text"
							class="clay-input font-mono text-xs"
							bind:value={rstSentinelExpected}
						/>
					</label>
				</div>

				<div class="flex items-center justify-between rounded-2xl bg-elevated px-4 py-2.5">
					<div>
						<div class="text-sm font-medium text-foreground">Unduh dari S3 bila file lokal hilang</div>
						<div class="text-xs text-muted-foreground">Opsional jika file backup lokal masih ada di agen.</div>
					</div>
					<button
						type="button"
						role="switch"
						aria-checked={rstUseS3}
						aria-label="Unduh S3 restore"
						onclick={() => (rstUseS3 = !rstUseS3)}
						class="relative inline-flex h-7 w-12 shrink-0 items-center rounded-full transition {rstUseS3
							? 'bg-primary'
							: 'bg-border'}"
					>
						<span
							class="inline-block h-5 w-5 transform rounded-full bg-card transition {rstUseS3
								? 'translate-x-6'
								: 'translate-x-1'}"
						></span>
					</button>
				</div>

				{#if rstUseS3}
					<div class="grid gap-3 sm:grid-cols-2">
						<label class="block space-y-1 text-sm sm:col-span-2">
							<span class="font-medium text-foreground">S3 Endpoint URL</span>
							<input type="url" required class="clay-input font-mono text-xs" bind:value={rstS3Endpoint} />
						</label>
						<label class="block space-y-1 text-sm">
							<span class="font-medium text-foreground">Bucket</span>
							<input type="text" required class="clay-input font-mono text-xs" bind:value={rstS3Bucket} />
						</label>
						<label class="block space-y-1 text-sm">
							<span class="font-medium text-foreground">Region</span>
							<input type="text" required class="clay-input font-mono text-xs" bind:value={rstS3Region} />
						</label>
						<label class="block space-y-1 text-sm">
							<span class="font-medium text-foreground">Access Key ID</span>
							<input type="text" required class="clay-input font-mono text-xs" bind:value={rstS3AccessKey} />
						</label>
						<label class="block space-y-1 text-sm">
							<span class="font-medium text-foreground">Secret Access Key</span>
							<input type="password" required class="clay-input font-mono text-xs" bind:value={rstS3SecretKey} />
						</label>
					</div>
				{/if}

				{#if rstDb.env === 'prod'}
					<label class="block space-y-1 text-sm">
						<span class="font-medium text-foreground">Approval ID Admin (khusus prod)</span>
						<input type="text" class="clay-input font-mono text-xs" bind:value={rstApprovalId} />
					</label>
				{/if}

				<div class="flex justify-end gap-2 pt-2">
					<button type="button" class="clay-button-secondary" onclick={() => (rstOpen = false)}>
						Batal
					</button>
					<button
						type="submit"
						class="clay-button-primary"
						disabled={rstBusy || artifactOptions.length === 0}
					>
						<span>{rstBusy ? 'Memulihkan...' : 'Jalankan Restore Terverifikasi'}</span>
					</button>
				</div>
			</form>
		</div>
	</div>
{/if}

<!-- Create Backup Schedule Modal -->
{#if schedOpen}
	<div
		use:portal
		class="fixed inset-0 z-50 flex items-center justify-center overflow-y-auto bg-black/50 p-4 backdrop-blur-sm"
		role="dialog"
		aria-modal="true"
		aria-labelledby="sched-title"
	>
		<div class="clay-card my-auto w-full max-w-2xl space-y-4 p-6">
			<div class="flex items-center justify-between">
				<div class="flex items-center gap-2">
					<CalendarClock size={18} class="text-primary" />
					<h2 id="sched-title" class="font-display text-lg font-bold text-foreground">
						Buat Jadwal Backup Otomatis
					</h2>
				</div>
				<button
					type="button"
					class="clay-button-secondary p-2"
					aria-label="Tutup modal jadwal"
					onclick={() => (schedOpen = false)}
				>
					<X size={16} />
				</button>
			</div>

			{#if schedErr}
				<div class="status-danger rounded-2xl px-3 py-2 text-xs">{schedErr}</div>
			{/if}

			<form onsubmit={submitSchedule} class="space-y-4">
				<div class="space-y-1.5">
					<span class="text-sm font-medium text-foreground">Database Target</span>
					<ChoiceCards label="Database Target" options={schedDbOptions} bind:value={schedDbId} columns="sm:grid-cols-2" />
				</div>

				{#if !schedDbId}
					<div class="space-y-3">
						{#if nodeOptions.length > 0}
							<ChoiceCards label="Node Target" options={nodeOptions} bind:value={schedNodeId} columns="sm:grid-cols-2" />
						{/if}
						<ChoiceCards label="Engine" options={SCHEDULE_ENGINE_OPTIONS} bind:value={schedEngine} columns="sm:grid-cols-2" />
						<label class="block space-y-1 text-sm">
							<span class="font-medium text-foreground">Target Path / Container</span>
							<input
								type="text"
								required
								class="clay-input font-mono text-xs"
								bind:value={schedTarget}
								placeholder="/var/www/app"
							/>
						</label>
					</div>
				{/if}

				<div class="grid gap-3 sm:grid-cols-2">
					<label class="block space-y-1 text-sm">
						<span class="font-medium text-foreground">Nama Jadwal</span>
						<input
							type="text"
							required
							class="clay-input"
							bind:value={schedName}
							placeholder="nightly-orders-pg"
						/>
					</label>
					<label class="block space-y-1 text-sm">
						<span class="font-medium text-foreground">Interval (detik &gt;= 300)</span>
						<input
							type="number"
							min="300"
							required
							class="clay-input font-mono text-xs"
							bind:value={schedCustomInterval}
						/>
					</label>
				</div>

				<ChoiceCards label="Preset Interval" options={INTERVAL_OPTIONS} bind:value={schedIntervalPreset} />

				<div class="grid gap-3 sm:grid-cols-2">
					<label class="block space-y-1 text-sm">
						<span class="font-medium text-foreground">Output Dir (opsional)</span>
						<input
							type="text"
							class="clay-input font-mono text-xs"
							bind:value={schedOutputDir}
							placeholder="Otomatis di backup_root"
						/>
					</label>
					<label class="block space-y-1 text-sm">
						<span class="font-medium text-foreground">Approval ID (node prod)</span>
						<input type="text" class="clay-input font-mono text-xs" bind:value={schedApprovalId} />
					</label>
				</div>

				<div class="flex justify-end gap-2 pt-2">
					<button type="button" class="clay-button-secondary" onclick={() => (schedOpen = false)}>
						Batal
					</button>
					<button type="submit" class="clay-button-primary" disabled={schedBusy}>
						<span>{schedBusy ? 'Menyimpan...' : 'Simpan Jadwal'}</span>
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
