<script lang="ts">
	import { onMount } from 'svelte';
	import {
		Bell,
		Plus,
		RefreshCw,
		Send,
		Trash2,
		Pencil,
		Power,
		Lock,
		CheckCircle2,
		AlertTriangle,
		X
	} from '@lucide/svelte';
	import {
		api,
		ApiError,
		setCsrfToken,
		type AlertEventSummary,
		type AlertRuleSummary,
		type AlertTestResult,
		type AuthMeResponse,
		type NodeSummary
	} from '#lib/api';
	import { formatUnixDateTime } from '#lib/format';
	import ChoiceCards from '#lib/components/ChoiceCards.svelte';
	import StepUpModal from '#lib/components/StepUpModal.svelte';

	let { data } = $props();
	let isAdmin = $derived(data.user?.role === 'admin');

	let rules = $state<AlertRuleSummary[]>([]);
	let events = $state<AlertEventSummary[]>([]);
	let nodes = $state<NodeSummary[]>([]);
	let loading = $state(true);
	let syncing = $state(false);
	let err = $state('');
	let notice = $state('');

	let eventStatusFilter = $state<'' | 'pending' | 'sending' | 'sent' | 'failed'>('');
	let eventRuleFilter = $state('');

	let stepUpOpen = $state(false);
	let pendingAfterStepUp: (() => void | Promise<void>) | null = null;

	// Create/Edit rule modal
	let modalOpen = $state(false);
	let editingRuleId = $state<string | null>(null);
	let formName = $state('');
	let formKind = $state<'offline' | 'high_cpu' | 'high_mem' | 'high_disk' | 'failed_deploy' | 'failed_backup'>('high_cpu');
	let formNodeScope = $state('');
	let formThreshold = $state(85);
	let formChannel = $state<'webhook' | 'telegram'>('webhook');
	let formWebhookUrl = $state('');
	let formWebhookSecret = $state('');
	let formTelegramToken = $state('');
	let formTelegramChatId = $state('');
	let formCooldownPreset = $state<'60' | '300' | '900' | '3600'>('300');
	let formCooldownCustom = $state(300);
	let formEnabled = $state(true);
	let formBusy = $state(false);
	let formErr = $state('');

	let testingRuleId = $state<string | null>(null);
	let togglingRuleId = $state<string | null>(null);
	let confirmDeleteId = $state<string | null>(null);
	let deletingRuleId = $state<string | null>(null);

	const KIND_OPTIONS = [
		{ value: 'offline', label: 'Node Offline', description: 'Agent terputus atau stale' },
		{ value: 'high_cpu', label: 'CPU Tinggi', description: 'Ambang batas % CPU' },
		{ value: 'high_mem', label: 'Memori Tinggi', description: 'Ambang batas % RAM' },
		{ value: 'high_disk', label: 'Disk Penuh', description: 'Ambang batas % Disk' },
		{ value: 'failed_deploy', label: 'Deploy Gagal', description: 'Rollout gagal / rollback' },
		{ value: 'failed_backup', label: 'Backup Gagal', description: 'Backup/verifikasi gagal' }
	];

	const CHANNEL_OPTIONS = [
		{ value: 'webhook', label: 'Webhook HTTPS', description: 'POST JSON + HMAC-SHA256' },
		{ value: 'telegram', label: 'Telegram Bot', description: 'sendMessage ke Chat/Group' }
	];

	const COOLDOWN_OPTIONS = [
		{ value: '60', label: '1 Menit', description: '60 detik' },
		{ value: '300', label: '5 Menit', description: '300 detik' },
		{ value: '900', label: '15 Menit', description: '900 detik' },
		{ value: '3600', label: '1 Jam', description: '3600 detik' }
	];

	const EVENT_STATUS_OPTIONS = [
		{ value: '', label: 'Semua' },
		{ value: 'pending', label: 'Pending' },
		{ value: 'sending', label: 'Mengirim' },
		{ value: 'sent', label: 'Terkirim' },
		{ value: 'failed', label: 'Gagal' }
	];

	let isMetricKind = $derived(
		formKind === 'high_cpu' || formKind === 'high_mem' || formKind === 'high_disk'
	);

	let nodeScopeOptions = $derived([
		{ value: '', label: 'Semua Node', description: 'Evaluasi seluruh armada' },
		...nodes
			.filter((n) => !n.revoked_at)
			.map((n) => ({
				value: n.id,
				label: n.name,
				description: `${n.env} · ${n.status}`
			}))
	]);

	let ruleFilterOptions = $derived([
		{ value: '', label: 'Semua Aturan', description: `${rules.length} aturan` },
		...rules.map((r) => ({
			value: r.id,
			label: r.name,
			description: `${kindLabel(r.kind)} · ${r.channel}`
		}))
	]);

	let activeRulesCount = $derived(rules.filter((r) => r.enabled).length);
	let sentCount = $derived(events.filter((e) => e.delivery_status === 'sent').length);
	let failedCount = $derived(events.filter((e) => e.delivery_status === 'failed').length);

	$effect(() => {
		formCooldownCustom = Number(formCooldownPreset);
	});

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

	function kindLabel(kind: string): string {
		switch (kind) {
			case 'offline':
				return 'Node Offline';
			case 'high_cpu':
				return 'CPU Tinggi';
			case 'high_mem':
				return 'Memori Tinggi';
			case 'high_disk':
				return 'Disk Penuh';
			case 'failed_deploy':
				return 'Deploy Gagal';
			case 'failed_backup':
				return 'Backup Gagal';
			default:
				return kind;
		}
	}

	function deliveryPillClass(status: string): string {
		if (status === 'sent') return 'status-ok';
		if (status === 'failed') return 'status-danger';
		return 'status-warn';
	}

	async function loadAll(quiet = false) {
		if (syncing) return;
		if (!isAdmin) {
			loading = false;
			return;
		}
		syncing = true;
		if (!quiet) loading = true;
		err = '';
		try {
			const evParams = new URLSearchParams({ limit: '50' });
			if (eventStatusFilter) evParams.set('status', eventStatusFilter);
			if (eventRuleFilter) evParams.set('rule_id', eventRuleFilter);

			const [ruleRes, evRes, nodeRes] = await Promise.all([
				api<{ rules: AlertRuleSummary[] }>('/alerts/rules'),
				api<{ events: AlertEventSummary[] }>(`/alerts/events?${evParams.toString()}`),
				api<{ nodes: NodeSummary[] }>('/nodes')
			]);
			rules = ruleRes.rules ?? [];
			events = evRes.events ?? [];
			nodes = nodeRes.nodes ?? [];
		} catch (e) {
			err = e instanceof ApiError ? e.message : 'Gagal memuat data alert dan outbox.';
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
	});

	function openCreateModal() {
		editingRuleId = null;
		formName = '';
		formKind = 'high_cpu';
		formNodeScope = '';
		formThreshold = 85;
		formChannel = 'webhook';
		formWebhookUrl = '';
		formWebhookSecret = '';
		formTelegramToken = '';
		formTelegramChatId = '';
		formCooldownPreset = '300';
		formCooldownCustom = 300;
		formEnabled = true;
		formErr = '';
		modalOpen = true;
	}

	function openEditModal(rule: AlertRuleSummary) {
		editingRuleId = rule.id;
		formName = rule.name;
		formKind = rule.kind as typeof formKind;
		formNodeScope = rule.node_id ?? '';
		formThreshold = rule.threshold ?? 85;
		formChannel = rule.channel === 'telegram' ? 'telegram' : 'webhook';
		formWebhookUrl = '';
		formWebhookSecret = '';
		formTelegramToken = '';
		formTelegramChatId = '';
		const cd = rule.cooldown_secs;
		if (cd === 60 || cd === 300 || cd === 900 || cd === 3600) {
			formCooldownPreset = String(cd) as typeof formCooldownPreset;
		} else {
			formCooldownPreset = '300';
		}
		formCooldownCustom = cd;
		formEnabled = rule.enabled;
		formErr = '';
		modalOpen = true;
	}

	function buildDestinationPayload(isEdit: boolean): Record<string, string> | undefined | null {
		if (formChannel === 'webhook') {
			const url = formWebhookUrl.trim();
			const secret = formWebhookSecret.trim();
			if (isEdit && !url && !secret) return undefined;
			if (!url) {
				formErr = 'URL webhook HTTPS wajib diisi (atau kosongkan semua field tujuan saat edit untuk mempertahankan konfigurasi tersimpan).';
				return null;
			}
			return secret ? { url, secret } : { url };
		}

		const bot_token = formTelegramToken.trim();
		const chat_id = formTelegramChatId.trim();
		if (isEdit && !bot_token && !chat_id) return undefined;
		if (!bot_token || !chat_id) {
			formErr = 'Bot Token dan Chat ID Telegram wajib diisi keduanya saat mengganti tujuan Telegram.';
			return null;
		}
		return { bot_token, chat_id };
	}

	async function submitRule(e: SubmitEvent) {
		e.preventDefault();
		if (formBusy) return;
		formErr = '';
		notice = '';

		const cleanName = formName.trim();
		if (!cleanName) {
			formErr = 'Nama aturan wajib diisi.';
			return;
		}
		const cd = Math.trunc(Number(formCooldownCustom));
		if (!Number.isFinite(cd) || cd < 60 || cd > 86400) {
			formErr = 'Cooldown harus antara 60 dan 86400 detik.';
			return;
		}

		const isEdit = editingRuleId !== null;
		const destPayload = buildDestinationPayload(isEdit);
		if (destPayload === null) return;

		formBusy = true;
		try {
			if (!isEdit) {
				const payload: Record<string, unknown> = {
					name: cleanName,
					kind: formKind,
					node_id: formNodeScope || null,
					channel: formChannel,
					destination: destPayload,
					cooldown_secs: cd,
					enabled: formEnabled
				};
				if (isMetricKind) {
					payload.threshold = Number(formThreshold);
				}
				await api('/alerts/rules', {
					method: 'POST',
					body: JSON.stringify(payload)
				});
				notice = `Aturan alert "${cleanName}" berhasil dibuat.`;
			} else {
				const payload: Record<string, unknown> = {
					name: cleanName,
					cooldown_secs: cd,
					enabled: formEnabled
				};
				if (isMetricKind) {
					payload.threshold = Number(formThreshold);
				}
				if (destPayload !== undefined) {
					payload.destination = destPayload;
				}
				await api(`/alerts/rules/${encodeURIComponent(editingRuleId!)}`, {
					method: 'PATCH',
					body: JSON.stringify(payload)
				});
				notice = `Aturan alert "${cleanName}" diperbarui.`;
			}
			modalOpen = false;
			await loadAll(true);
		} catch (e) {
			if (e instanceof ApiError && e.code === 'STEP_UP_REQUIRED') {
				pendingAfterStepUp = async () => {
					modalOpen = true;
				};
				modalOpen = false;
				stepUpOpen = true;
				return;
			}
			formErr = e instanceof ApiError ? e.message : 'Gagal menyimpan aturan alert.';
		} finally {
			formBusy = false;
		}
	}

	async function toggleRuleEnabled(rule: AlertRuleSummary) {
		if (togglingRuleId) return;
		togglingRuleId = rule.id;
		err = '';
		notice = '';
		try {
			await api(`/alerts/rules/${encodeURIComponent(rule.id)}`, {
				method: 'PATCH',
				body: JSON.stringify({ enabled: !rule.enabled })
			});
			notice = `Aturan "${rule.name}" ${!rule.enabled ? 'diaktifkan' : 'dinonaktifkan'}.`;
			await loadAll(true);
		} catch (e) {
			if (e instanceof ApiError && e.code === 'STEP_UP_REQUIRED') {
				pendingAfterStepUp = () => toggleRuleEnabled(rule);
				stepUpOpen = true;
				return;
			}
			err = e instanceof ApiError ? e.message : 'Gagal mengubah status aturan alert.';
		} finally {
			togglingRuleId = null;
		}
	}

	async function testRuleDelivery(rule: AlertRuleSummary) {
		if (testingRuleId) return;
		testingRuleId = rule.id;
		err = '';
		notice = '';
		try {
			const res = await api<AlertTestResult>(`/alerts/rules/${encodeURIComponent(rule.id)}/test`, {
				method: 'POST',
				body: '{}'
			});
			if (res.delivery_status === 'sent') {
				notice = `Tes notifikasi "${rule.name}" berhasil terkirim (event ${res.event_id.slice(0, 8)}).`;
			} else {
				err = `Tes notifikasi "${rule.name}" gagal (${res.delivery_status}): ${res.last_error ?? 'lihat outbox'}`;
			}
			await loadAll(true);
		} catch (e) {
			if (e instanceof ApiError && e.code === 'STEP_UP_REQUIRED') {
				pendingAfterStepUp = () => testRuleDelivery(rule);
				stepUpOpen = true;
				return;
			}
			err = e instanceof ApiError ? e.message : 'Gagal menjalankan tes notifikasi.';
		} finally {
			testingRuleId = null;
		}
	}

	async function deleteRule(rule: AlertRuleSummary) {
		if (deletingRuleId) return;
		deletingRuleId = rule.id;
		err = '';
		notice = '';
		try {
			await api(`/alerts/rules/${encodeURIComponent(rule.id)}`, {
				method: 'DELETE'
			});
			confirmDeleteId = null;
			notice = `Aturan "${rule.name}" dihapus.`;
			if (eventRuleFilter === rule.id) eventRuleFilter = '';
			await loadAll(true);
		} catch (e) {
			if (e instanceof ApiError && e.code === 'STEP_UP_REQUIRED') {
				pendingAfterStepUp = () => deleteRule(rule);
				stepUpOpen = true;
				return;
			}
			err = e instanceof ApiError ? e.message : 'Gagal menghapus aturan alert.';
		} finally {
			deletingRuleId = null;
		}
	}
</script>

<svelte:head>
	<title>Alerts — OpsKu</title>
</svelte:head>

<svelte:window onkeydown={onKeydown} />

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-3">
		<div>
			<h1 class="font-display text-2xl font-bold text-foreground sm:text-3xl">
				Alerts &amp; Notifikasi
			</h1>
			<p class="mt-1 text-sm text-muted-foreground">
				Aturan pemantauan armada per node, enkripsi kredensial tujuan, serta outbox pengiriman persisten.
			</p>
		</div>
		{#if isAdmin}
			<div class="flex flex-wrap items-center gap-2">
				<button type="button" class="clay-button-secondary" onclick={() => loadAll(true)} disabled={syncing}>
					<RefreshCw size={16} class={syncing ? 'animate-spin' : ''} />
					<span>Segarkan</span>
				</button>
				<button type="button" class="clay-button-primary" onclick={openCreateModal}>
					<Plus size={16} />
					<span>Buat Aturan</span>
				</button>
			</div>
		{/if}
	</div>

	{#if !isAdmin}
		<div class="status-warn flex items-start gap-2 rounded-2xl px-4 py-3 text-sm" role="alert">
			<Lock size={16} class="mt-0.5 shrink-0" />
			<span>Halaman aturan alert dan log pengiriman hanya dapat diakses oleh administrator.</span>
		</div>
	{:else}
		{#if err}
			<div class="status-danger flex items-center gap-2 rounded-2xl px-4 py-3 text-sm" role="alert">
				<AlertTriangle size={16} class="shrink-0" />
				<span>{err}</span>
			</div>
		{/if}

		{#if notice}
			<div class="status-ok flex items-center gap-2 rounded-2xl px-4 py-3 text-sm" role="status">
				<CheckCircle2 size={16} class="shrink-0" />
				<span>{notice}</span>
			</div>
		{/if}

		<section class="grid grid-cols-2 gap-3 lg:grid-cols-4">
			<div class="clay-card p-4">
				<div class="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Total Aturan</div>
				<div class="mt-2 font-mono text-2xl font-bold tabular-nums text-foreground">{rules.length}</div>
			</div>
			<div class="clay-card p-4">
				<div class="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Aktif</div>
				<div class="mt-2 font-mono text-2xl font-bold tabular-nums text-foreground">{activeRulesCount}</div>
			</div>
			<div class="clay-card p-4">
				<div class="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Outbox Terkirim</div>
				<div class="mt-2 font-mono text-2xl font-bold tabular-nums text-foreground">{sentCount}</div>
			</div>
			<div class="clay-card p-4">
				<div class="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Outbox Gagal</div>
				<div class="mt-2 font-mono text-2xl font-bold tabular-nums text-foreground">{failedCount}</div>
			</div>
		</section>

		<section class="space-y-3" aria-label="Daftar aturan alert">
			<h2 class="font-display text-lg font-bold text-foreground">Aturan Alert</h2>
			{#if loading}
				<div class="clay-card p-6 text-sm text-muted-foreground">Memuat aturan alert...</div>
			{:else if rules.length === 0}
				<div class="clay-card p-6 text-center text-sm text-muted-foreground">
					Belum ada aturan alert dikonfigurasi. Klik <strong>Buat Aturan</strong> untuk memantau node.
				</div>
			{:else}
				<div class="grid gap-3 md:grid-cols-2">
					{#each rules as rule (rule.id)}
						<article class="clay-card flex flex-col justify-between gap-4 p-5">
							<div class="space-y-2">
								<div class="flex flex-wrap items-start justify-between gap-2">
									<div>
										<h3 class="font-display text-base font-bold text-foreground">{rule.name}</h3>
										<div class="mt-0.5 text-xs text-muted-foreground">
											{kindLabel(rule.kind)}
											{#if rule.threshold !== null}
												&ge; <span class="font-mono font-semibold text-foreground">{rule.threshold}%</span>
											{/if}
											&middot; {rule.node_name ?? 'Semua Node'}
										</div>
									</div>
									<span class="rounded-full px-2.5 py-0.5 text-xs font-semibold {rule.enabled ? 'status-ok' : 'bg-elevated text-muted-foreground'}">
										{rule.enabled ? 'Aktif' : 'Nonaktif'}
									</span>
								</div>

								<dl class="grid grid-cols-2 gap-2 rounded-xl bg-elevated/60 p-3 text-xs">
									<div>
										<dt class="text-muted-foreground">Channel</dt>
										<dd class="mt-0.5 font-mono font-semibold text-foreground">
											{rule.channel} ({rule.destination_hint})
										</dd>
									</div>
									<div>
										<dt class="text-muted-foreground">Cooldown / Node</dt>
										<dd class="mt-0.5 font-mono font-semibold text-foreground">{rule.cooldown_secs}d</dd>
									</div>
								</dl>
							</div>

							<div class="flex flex-wrap items-center justify-between gap-2 border-t border-border/60 pt-3">
								<div class="flex flex-wrap items-center gap-2">
									<button
										type="button"
										class="clay-button-secondary px-3 py-1.5 text-xs"
										disabled={testingRuleId === rule.id}
										onclick={() => testRuleDelivery(rule)}
									>
										<Send size={14} />
										<span>{testingRuleId === rule.id ? 'Mengirim...' : 'Test Notifikasi'}</span>
									</button>
									<button
										type="button"
										class="clay-button-secondary px-3 py-1.5 text-xs"
										disabled={togglingRuleId === rule.id}
										onclick={() => toggleRuleEnabled(rule)}
									>
										<Power size={14} />
										<span>{rule.enabled ? 'Nonaktifkan' : 'Aktifkan'}</span>
									</button>
								</div>

								<div class="flex flex-wrap items-center gap-2">
									<button
										type="button"
										class="clay-button-secondary px-3 py-1.5 text-xs"
										onclick={() => openEditModal(rule)}
									>
										<Pencil size={14} />
										<span>Edit</span>
									</button>

									{#if confirmDeleteId === rule.id}
										<button
											type="button"
											class="clay-button-primary bg-danger px-3 py-1.5 text-xs"
											disabled={deletingRuleId === rule.id}
											onclick={() => deleteRule(rule)}
										>
											{deletingRuleId === rule.id ? 'Menghapus...' : 'Ya, Hapus'}
										</button>
										<button
											type="button"
											class="clay-button-secondary px-3 py-1.5 text-xs"
											onclick={() => (confirmDeleteId = null)}
										>
											Batal
										</button>
									{:else}
										<button
											type="button"
											class="clay-button-secondary px-3 py-1.5 text-xs text-danger"
											onclick={() => (confirmDeleteId = rule.id)}
										>
											<Trash2 size={14} />
											<span>Hapus</span>
										</button>
									{/if}
								</div>
							</div>
						</article>
					{/each}
				</div>
			{/if}
		</section>

		<section class="space-y-3" aria-label="Outbox pengiriman alert">
			<div class="flex flex-wrap items-center justify-between gap-2">
				<h2 class="font-display text-lg font-bold text-foreground">Riwayat Outbox Pengiriman</h2>
				<span class="text-xs text-muted-foreground">Maks 3 percobaan &middot; backoff 10d &amp; 60d</span>
			</div>

			<div class="clay-card space-y-3 p-4">
				<ChoiceCards
					label="Status Pengiriman"
					options={EVENT_STATUS_OPTIONS}
					bind:value={eventStatusFilter}
					columns="sm:grid-cols-5"
				/>
				{#if rules.length > 0}
					<ChoiceCards
						label="Filter Aturan"
						options={ruleFilterOptions}
						bind:value={eventRuleFilter}
						columns="sm:grid-cols-3"
					/>
				{/if}
				<div class="flex flex-wrap justify-end gap-2">
					{#if eventStatusFilter || eventRuleFilter}
						<button
							type="button"
							class="clay-button-secondary"
							onclick={() => {
								eventStatusFilter = '';
								eventRuleFilter = '';
								void loadAll(true);
							}}
						>
							Reset Filter
						</button>
					{/if}
					<button type="button" class="clay-button-secondary" onclick={() => loadAll(true)} disabled={syncing}>
						Terapkan Filter
					</button>
				</div>
			</div>

			{#if events.length === 0}
				<div class="clay-card p-6 text-center text-sm text-muted-foreground">
					Belum ada event pengiriman alert yang cocok dengan filter.
				</div>
			{:else}
				<div class="grid gap-3">
					{#each events as ev (ev.id)}
						<article class="clay-card space-y-2 p-4">
							<div class="flex flex-wrap items-start justify-between gap-2">
								<div class="min-w-0 space-y-1">
									<div class="flex flex-wrap items-center gap-2">
										<span class="font-display text-sm font-bold text-foreground">{ev.rule_name}</span>
										<span class="rounded-full bg-elevated px-2 py-0.5 text-[11px] font-mono text-muted-foreground">
											{ev.channel}
										</span>
										<span class="rounded-full bg-elevated px-2 py-0.5 text-[11px] font-mono text-muted-foreground">
											{ev.node_name ?? 'Global'}
										</span>
										{#if ev.is_test}
											<span class="rounded-full bg-primary/15 px-2 py-0.5 text-[11px] font-semibold text-primary">
												TEST
											</span>
										{/if}
									</div>
									<p class="text-sm text-foreground">{ev.summary}</p>
								</div>

								<div class="flex flex-col items-end gap-1">
									<span class="rounded-full px-2.5 py-0.5 text-xs font-semibold {deliveryPillClass(ev.delivery_status)}">
										{ev.delivery_status} ({ev.attempts}/3)
									</span>
									<span class="font-mono text-[11px] text-muted-foreground">
										{formatUnixDateTime(ev.sent_at ?? ev.created_at)}
									</span>
								</div>
							</div>

							{#if ev.last_error}
								<div class="status-danger rounded-xl px-3 py-2 font-mono text-xs break-words">
									{ev.last_error}
								</div>
							{/if}
						</article>
					{/each}
				</div>
			{/if}
		</section>
	{/if}
</div>

{#if modalOpen}
	<div
		use:portal
		class="fixed inset-0 z-50 flex items-center justify-center overflow-y-auto bg-black/50 p-4 backdrop-blur-sm"
		role="dialog"
		aria-modal="true"
		aria-labelledby="alert-rule-modal-title"
	>
		<div class="clay-card my-auto w-full max-w-2xl space-y-4 p-6">
			<div class="flex items-center justify-between">
				<div class="flex items-center gap-2">
					<Bell size={18} class="text-primary" />
					<h2 id="alert-rule-modal-title" class="font-display text-lg font-bold text-foreground">
						{editingRuleId ? 'Edit Aturan Alert' : 'Buat Aturan Alert Baru'}
					</h2>
				</div>
				<button
					type="button"
					class="clay-button-secondary p-2"
					aria-label="Tutup modal aturan alert"
					onclick={() => (modalOpen = false)}
				>
					<X size={16} />
				</button>
			</div>

			<div class="status-warn flex items-start gap-2 rounded-2xl px-3.5 py-2.5 text-xs">
				<Lock size={14} class="mt-0.5 shrink-0" />
				<span>
					Webhook wajib memakai <strong>https://</strong> tanpa redirect maupun IP privat/loopback (anti-SSRF).
					Secret &amp; token Telegram disegel AES-256-GCM dan tidak pernah dikembalikan di API.
				</span>
			</div>

			{#if formErr}
				<div class="status-danger rounded-2xl px-3 py-2 text-xs">{formErr}</div>
			{/if}

			<form onsubmit={submitRule} class="space-y-4">
				<label class="block space-y-1 text-sm">
					<span class="font-medium text-foreground">Nama Aturan</span>
					<input
						type="text"
						required
						maxlength="128"
						class="clay-input"
						bind:value={formName}
						placeholder="Contoh: CPU Tinggi Produksi"
					/>
				</label>

				{#if !editingRuleId}
					<ChoiceCards label="Jenis Pemicu" options={KIND_OPTIONS} bind:value={formKind} columns="sm:grid-cols-2" />
					<ChoiceCards label="Cakupan Node" options={nodeScopeOptions} bind:value={formNodeScope} columns="sm:grid-cols-2" />
				{/if}

				{#if isMetricKind}
					<label class="block space-y-1 text-sm">
						<span class="font-medium text-foreground">Ambang Batas (% · 1–100)</span>
						<input
							type="number"
							min="1"
							max="100"
							step="0.5"
							required
							class="clay-input font-mono text-xs"
							bind:value={formThreshold}
						/>
					</label>
				{/if}

				{#if !editingRuleId}
					<ChoiceCards label="Channel Pengiriman" options={CHANNEL_OPTIONS} bind:value={formChannel} columns="sm:grid-cols-2" />
				{/if}

				{#if formChannel === 'webhook'}
					<div class="grid gap-3 sm:grid-cols-2">
						<label class="block space-y-1 text-sm">
							<span class="font-medium text-foreground">
								URL Webhook HTTPS {editingRuleId ? '(kosongkan jika tetap)' : ''}
							</span>
							<input
								type="url"
								required={!editingRuleId}
								class="clay-input font-mono text-xs"
								bind:value={formWebhookUrl}
								placeholder="https://hooks.example.com/opsku"
							/>
						</label>
						<label class="block space-y-1 text-sm">
							<span class="font-medium text-foreground">Secret HMAC-SHA256 (opsional)</span>
							<input
								type="password"
								class="clay-input font-mono text-xs"
								bind:value={formWebhookSecret}
								placeholder={editingRuleId ? 'Biarkan kosong agar tetap' : 'Untuk header X-Opsku-Signature-256'}
							/>
						</label>
					</div>
				{:else}
					<div class="grid gap-3 sm:grid-cols-2">
						<label class="block space-y-1 text-sm">
							<span class="font-medium text-foreground">
								Telegram Bot Token {editingRuleId ? '(kosongkan jika tetap)' : ''}
							</span>
							<input
								type="password"
								required={!editingRuleId}
								class="clay-input font-mono text-xs"
								bind:value={formTelegramToken}
								placeholder="123456:ABC-DEF..."
							/>
						</label>
						<label class="block space-y-1 text-sm">
							<span class="font-medium text-foreground">
								Telegram Chat ID {editingRuleId ? '(kosongkan jika tetap)' : ''}
							</span>
							<input
								type="text"
								required={!editingRuleId}
								class="clay-input font-mono text-xs"
								bind:value={formTelegramChatId}
								placeholder="-1001234567890"
							/>
						</label>
					</div>
				{/if}

				<ChoiceCards label="Preset Cooldown" options={COOLDOWN_OPTIONS} bind:value={formCooldownPreset} columns="sm:grid-cols-4" />

				<div class="grid gap-3 sm:grid-cols-2">
					<label class="block space-y-1 text-sm">
						<span class="font-medium text-foreground">Cooldown Detik (60–86400)</span>
						<input
							type="number"
							min="60"
							max="86400"
							required
							class="clay-input font-mono text-xs"
							bind:value={formCooldownCustom}
						/>
					</label>
					<label class="flex min-h-[44px] items-center gap-2.5 pt-6 text-sm font-medium text-foreground">
						<input type="checkbox" class="h-4 w-4 accent-primary" bind:checked={formEnabled} />
						<span>Aktifkan aturan ini</span>
					</label>
				</div>

				<div class="flex justify-end gap-2 pt-2">
					<button type="button" class="clay-button-secondary" onclick={() => (modalOpen = false)}>
						Batal
					</button>
					<button type="submit" class="clay-button-primary" disabled={formBusy}>
						{formBusy ? 'Menyimpan...' : editingRuleId ? 'Simpan Perubahan' : 'Buat Aturan'}
					</button>
				</div>
			</form>
		</div>
	</div>
{/if}

<StepUpModal
	bind:open={stepUpOpen}
	totpEnabled={data.totpEnabled}
	onVerified={() => {
		const next = pendingAfterStepUp;
		pendingAfterStepUp = null;
		if (next) void next();
	}}
/>
