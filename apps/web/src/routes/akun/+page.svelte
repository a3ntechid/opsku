<script lang="ts">
	import { onMount } from 'svelte';
	import {
		ShieldCheck,
		KeyRound,
		Copy,
		Trash2,
		Check,
		Plus,
		Download,
		Smartphone,
		RefreshCw
	} from '@lucide/svelte';
	import { api, ApiError, setCsrfToken, type ApiKeySummary, type AuthMeResponse, type AuthStatusResponse } from '#lib/api';
	import { pwa } from '#lib/pwa.svelte';
	import ChoiceCards from '#lib/components/ChoiceCards.svelte';
	import StepUpModal from '#lib/components/StepUpModal.svelte';

	let { data } = $props();

	let profile = $state<AuthMeResponse | null>(null);
	let ssoEnabled = $state(false);
	let keys = $state<ApiKeySummary[]>([]);
	let loading = $state(true);
	let err = $state('');
	let notice = $state('');

	let stepUpOpen = $state(false);
	let pendingAfterStepUp: (() => void | Promise<void>) | null = null;

	// TOTP state
	let totpSecret = $state('');
	let totpUri = $state('');
	let totpCode = $state('');
	let recoveryCodes = $state<string[]>([]);
	let recoveryAck = $state(false);
	let disablePassword = $state('');
	let disableCode = $state('');
	let disableUseRecovery = $state(false);
	let totpBusy = $state(false);

	// API Key state
	let keyName = $state('');
	let keyScopes = $state<string[]>(['read', 'nodes:read']);
	let keyTtl = $state('2592000');
	let createdKey = $state('');
	let copiedTag = $state('');
	let keyBusy = $state(false);
	let confirmRevokeId = $state<string | null>(null);

	const READ_SCOPES = ['read', 'nodes:read', 'compose:lint', 'backups:read'];
	const WRITE_SCOPES = ['write', 'nodes:write', 'backups:write'];
	const TTL_OPTIONS = [
		{ value: '604800', label: '7 hari' },
		{ value: '2592000', label: '30 hari' },
		{ value: '7776000', label: '90 hari' }
	];

	let canWriteScopes = $derived(
		(profile?.user.role ?? data.user?.role) === 'operator' ||
			(profile?.user.role ?? data.user?.role) === 'admin'
	);
	let availableScopes = $derived(canWriteScopes ? [...READ_SCOPES, ...WRITE_SCOPES] : READ_SCOPES);

	let isReauthFresh = $derived.by(() => {
		const ts = profile?.reauthenticated_at ?? data.reauthenticatedAt;
		if (!ts) return false;
		return Math.floor(Date.now() / 1000) - ts <= 300;
	});

	async function refreshAll() {
		err = '';
		try {
			const [me, statusRes, keysRes] = await Promise.all([
				api<AuthMeResponse>('/auth/me'),
				api<AuthStatusResponse>('/auth/status'),
				api<{ api_keys: ApiKeySummary[] }>('/api-keys')
			]);
			profile = me;
			setCsrfToken(me.csrf);
			ssoEnabled = statusRes.sso_enabled;
			keys = Array.isArray(keysRes?.api_keys) ? keysRes.api_keys : [];
		} catch (e) {
			err = e instanceof ApiError ? e.message : 'Gagal memuat data akun.';
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		refreshAll();
	});

	function requireStepUp(action: () => void | Promise<void>) {
		if (isReauthFresh) {
			action();
			return;
		}
		pendingAfterStepUp = action;
		stepUpOpen = true;
	}

	async function onStepUpDone() {
		await refreshAll();
		const fn = pendingAfterStepUp;
		pendingAfterStepUp = null;
		if (fn) await fn();
	}

	async function copyText(tag: string, text: string) {
		try {
			await navigator.clipboard.writeText(text);
			copiedTag = tag;
			setTimeout(() => {
				if (copiedTag === tag) copiedTag = '';
			}, 2000);
		} catch {
			err = 'Clipboard tidak tersedia. Salin teks secara manual.';
		}
	}

	async function startTotpSetup() {
		if (totpBusy) return;
		err = '';
		notice = '';
		totpBusy = true;
		try {
			const res = await api<{ secret: string; otpauth_uri: string }>('/auth/totp/setup', {
				method: 'POST',
				body: JSON.stringify({})
			});
			totpSecret = res.secret;
			totpUri = res.otpauth_uri;
			totpCode = '';
		} catch (e) {
			if (e instanceof ApiError && e.status === 403) {
				pendingAfterStepUp = startTotpSetup;
				stepUpOpen = true;
			} else {
				err = e instanceof ApiError ? e.message : 'Gagal memulai setup 2FA.';
			}
		} finally {
			totpBusy = false;
		}
	}

	async function enableTotp(e: SubmitEvent) {
		e.preventDefault();
		if (totpBusy) return;
		err = '';
		notice = '';
		totpBusy = true;
		try {
			const res = await api<{ ok: boolean; recovery_codes: string[] }>('/auth/totp/enable', {
				method: 'POST',
				body: JSON.stringify({ code: totpCode.trim() })
			});
			recoveryCodes = Array.isArray(res.recovery_codes) ? res.recovery_codes : [];
			recoveryAck = false;
			totpSecret = '';
			totpUri = '';
			totpCode = '';
			notice = '2FA aktif. Simpan kode pemulihan sekarang — hanya ditampilkan sekali.';
			await refreshAll();
		} catch (e) {
			err = e instanceof ApiError ? e.message : 'Gagal mengaktifkan 2FA.';
		} finally {
			totpBusy = false;
		}
	}

	async function disableTotp(e: SubmitEvent) {
		e.preventDefault();
		if (totpBusy) return;
		err = '';
		notice = '';
		totpBusy = true;
		try {
			const payload: Record<string, string> = {};
			if (disablePassword) payload.password = disablePassword;
			if (disableUseRecovery) payload.recovery_code = disableCode.trim();
			else payload.code = disableCode.trim();

			await api('/auth/totp/disable', {
				method: 'POST',
				body: JSON.stringify(payload)
			});
			disablePassword = '';
			disableCode = '';
			notice = '2FA berhasil dinonaktifkan.';
			await refreshAll();
		} catch (e) {
			if (e instanceof ApiError && e.status === 403) {
				stepUpOpen = true;
			} else {
				err = e instanceof ApiError ? e.message : 'Gagal menonaktifkan 2FA.';
			}
		} finally {
			totpBusy = false;
		}
	}

	function toggleScope(scope: string) {
		if (keyScopes.includes(scope)) {
			keyScopes = keyScopes.filter((s) => s !== scope);
		} else {
			keyScopes = [...keyScopes, scope];
		}
	}

	async function createApiKey(e: SubmitEvent) {
		e.preventDefault();
		if (keyBusy) return;
		if (keyScopes.length === 0) {
			err = 'Pilih minimal satu scope kunci API.';
			return;
		}
		err = '';
		notice = '';
		createdKey = '';
		keyBusy = true;
		try {
			const res = await api<{ key: string; name: string }>('/api-keys', {
				method: 'POST',
				body: JSON.stringify({
					name: keyName.trim(),
					scopes: keyScopes,
					expires_in_secs: Number.parseInt(keyTtl, 10)
				})
			});
			createdKey = res.key;
			keyName = '';
			notice = `Kunci API "${res.name}" dibuat. Salin sekarang karena tidak akan tampil lagi.`;
			await refreshAll();
		} catch (e) {
			err = e instanceof ApiError ? e.message : 'Gagal membuat kunci API.';
		} finally {
			keyBusy = false;
		}
	}

	async function revokeApiKey(id: string) {
		err = '';
		notice = '';
		try {
			await api(`/api-keys/${id}`, { method: 'DELETE' });
			confirmRevokeId = null;
			notice = 'Kunci API dicabut.';
			await refreshAll();
		} catch (e) {
			err = e instanceof ApiError ? e.message : 'Gagal mencabut kunci API.';
		}
	}

	function fmtTs(ts: number | null): string {
		if (!ts) return '—';
		return new Date(ts * 1000).toLocaleString('id-ID');
	}
</script>

<svelte:head>
	<title>Akun &amp; Keamanan — OpsKu</title>
</svelte:head>

<div class="space-y-6">
	<div class="flex flex-wrap items-end justify-between gap-3">
		<div>
			<h1 class="font-display text-2xl font-bold text-foreground sm:text-3xl">Akun &amp; Keamanan</h1>
			<p class="mt-1 text-sm text-muted-foreground">
				Kelola autentikasi dua faktor, tautan Busyra ID, dan kunci API pribadi.
			</p>
		</div>
		<button type="button" class="clay-button-secondary" onclick={() => (stepUpOpen = true)}>
			<ShieldCheck size={16} />
			<span>{isReauthFresh ? 'Step-up Aktif' : 'Verifikasi Ulang'}</span>
		</button>
	</div>

	{#if notice}
		<div class="status-ok rounded-2xl px-4 py-3 text-sm" role="status">{notice}</div>
	{/if}
	{#if err}
		<div class="status-danger rounded-2xl px-4 py-3 text-sm" role="alert">{err}</div>
	{/if}

	<!-- Profil -->
	<section class="clay-card p-5 sm:p-6">
		<h2 class="font-display text-lg font-bold text-foreground">Profil Pengguna</h2>
		{#if loading && !profile}
			<div class="mt-3 h-20 animate-pulse rounded-2xl bg-elevated"></div>
		{:else}
			{@const u = profile?.user ?? data.user}
			<dl class="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
				<div class="clay-card-elevated p-3.5">
					<dt class="text-xs font-semibold uppercase text-muted-foreground">Nama</dt>
					<dd class="mt-1 text-sm font-bold text-foreground">{u?.name ?? '—'}</dd>
				</div>
				<div class="clay-card-elevated p-3.5">
					<dt class="text-xs font-semibold uppercase text-muted-foreground">Email</dt>
					<dd class="mt-1 truncate text-sm font-semibold text-foreground">{u?.email ?? '—'}</dd>
				</div>
				<div class="clay-card-elevated p-3.5">
					<dt class="text-xs font-semibold uppercase text-muted-foreground">Peran</dt>
					<dd class="mt-1 text-sm font-bold uppercase text-primary">{u?.role ?? '—'}</dd>
				</div>
				<div class="clay-card-elevated p-3.5">
					<dt class="text-xs font-semibold uppercase text-muted-foreground">Akses Shell</dt>
					<dd class="mt-1 text-sm font-semibold text-foreground">
						{u?.allow_shell ? 'Diizinkan' : 'Tidak aktif'}
					</dd>
				</div>
			</dl>
		{/if}
	</section>

	<!-- TOTP 2FA -->
	<section class="clay-card space-y-4 p-5 sm:p-6">
		<div class="flex flex-wrap items-center justify-between gap-3">
			<div class="flex items-center gap-2.5">
				<ShieldCheck size={20} class="text-primary" />
				<h2 class="font-display text-lg font-bold text-foreground">Autentikasi Dua Faktor (TOTP)</h2>
			</div>
			<span
				class="rounded-full px-3 py-1 text-xs font-semibold uppercase {(profile?.totp_enabled ?? data.totpEnabled)
					? 'status-ok'
					: 'status-warn'}"
			>
				{(profile?.totp_enabled ?? data.totpEnabled) ? 'Aktif' : 'Belum Aktif'}
			</span>
		</div>

		{#if recoveryCodes.length > 0 && !recoveryAck}
			<div class="status-warn space-y-3 rounded-2xl p-4">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<strong class="text-sm">Kode Pemulihan (Simpan Sekarang)</strong>
					<button
						type="button"
						class="clay-button-secondary !min-h-[44px]"
						onclick={() => copyText('recovery', recoveryCodes.join('\n'))}
					>
						{#if copiedTag === 'recovery'}<Check size={16} />{:else}<Copy size={16} />{/if}
						<span>{copiedTag === 'recovery' ? 'Tersalin' : 'Salin Semua'}</span>
					</button>
				</div>
				<ul class="grid grid-cols-2 gap-2 font-mono text-sm tabular-nums sm:grid-cols-5">
					{#each recoveryCodes as rc (rc)}
						<li class="rounded-xl border border-border bg-card px-2.5 py-1.5 text-center text-foreground">{rc}</li>
					{/each}
				</ul>
				<button type="button" class="clay-button-primary" onclick={() => { recoveryAck = true; recoveryCodes = []; }}>
					Saya sudah menyimpan kode pemulihan
				</button>
			</div>
		{/if}

		{#if !(profile?.totp_enabled ?? data.totpEnabled)}
			{#if !totpSecret}
				<p class="text-sm text-muted-foreground">
					Tambahkan lapisan keamanan kedua dengan aplikasi autentikator (TOTP 6 digit). Memerlukan verifikasi ulang.
				</p>
				<button
					type="button"
					class="clay-button-primary"
					disabled={totpBusy}
					onclick={() => requireStepUp(startTotpSetup)}
				>
					<ShieldCheck size={16} />
					<span>{totpBusy ? 'Menyiapkan...' : 'Aktifkan 2FA'}</span>
				</button>
			{:else}
				<div class="clay-card-elevated space-y-4 p-4">
					<div class="space-y-1.5">
						<div class="text-xs font-semibold uppercase text-muted-foreground">Kunci Rahasia Base32</div>
						<div class="flex flex-wrap items-center gap-2">
							<code class="rounded-xl border border-border bg-card px-3 py-2 font-mono text-sm text-foreground break-all">
								{totpSecret}
							</code>
							<button
								type="button"
								class="clay-button-secondary"
								onclick={() => copyText('secret', totpSecret)}
							>
								{#if copiedTag === 'secret'}<Check size={16} />{:else}<Copy size={16} />{/if}
								<span>Salin</span>
							</button>
						</div>
					</div>
					<div class="space-y-1">
						<div class="text-xs font-semibold uppercase text-muted-foreground">URI otpauth://</div>
						<code class="block break-all rounded-xl border border-border bg-card px-3 py-2 font-mono text-xs text-muted-foreground">
							{totpUri}
						</code>
					</div>
					<form onsubmit={enableTotp} class="flex flex-wrap items-end gap-3">
						<label class="min-w-[180px] flex-1 space-y-1.5">
							<span class="text-sm font-semibold text-foreground">Kode Verifikasi 6 Digit</span>
							<input
								type="text"
								class="clay-input font-mono tabular-nums"
								inputmode="numeric"
								required
								bind:value={totpCode}
								placeholder="123456"
							/>
						</label>
						<button type="submit" class="clay-button-primary" disabled={totpBusy}>
							Konfirmasi &amp; Aktifkan
						</button>
					</form>
				</div>
			{/if}
		{:else}
			<form onsubmit={(e) => { e.preventDefault(); requireStepUp(() => disableTotp(e)); }} class="clay-card-elevated space-y-3 p-4">
				<p class="text-sm text-muted-foreground">
					Menonaktifkan 2FA memerlukan verifikasi ulang, kata sandi (untuk akun lokal), dan kode TOTP atau pemulihan.
				</p>
				<div class="grid gap-3 sm:grid-cols-2">
					<label class="space-y-1.5">
						<span class="text-sm font-semibold text-foreground">Kata Sandi</span>
						<input
							type="password"
							class="clay-input"
							autocomplete="current-password"
							bind:value={disablePassword}
							placeholder="Kosongkan jika akun SSO saja"
						/>
					</label>
					<label class="space-y-1.5">
						<span class="text-sm font-semibold text-foreground">
							{disableUseRecovery ? 'Kode Pemulihan' : 'Kode 2FA (6 Digit)'}
						</span>
						<input
							type="text"
							class="clay-input font-mono tabular-nums"
							required
							bind:value={disableCode}
							placeholder={disableUseRecovery ? 'XXXXX-XXXXX' : '123456'}
						/>
					</label>
				</div>
				<div class="flex flex-wrap items-center justify-between gap-2">
					<button
						type="button"
						class="min-h-[44px] text-sm font-medium text-primary underline underline-offset-2"
						onclick={() => (disableUseRecovery = !disableUseRecovery)}
					>
						{disableUseRecovery ? 'Gunakan kode TOTP' : 'Gunakan kode pemulihan'}
					</button>
					<button type="submit" class="clay-button-danger" disabled={totpBusy}>
						Nonaktifkan 2FA
					</button>
				</div>
			</form>
		{/if}
	</section>

	<!-- SSO Busyra ID -->
	{#if ssoEnabled || (profile?.sso_linked ?? data.ssoLinked)}
		<section class="clay-card flex flex-wrap items-center justify-between gap-4 p-5 sm:p-6">
			<div>
				<h2 class="font-display text-lg font-bold text-foreground">Busyra ID (SSO)</h2>
				<p class="mt-1 text-sm text-muted-foreground">
					{(profile?.sso_linked ?? data.ssoLinked)
						? 'Akun Anda sudah tertaut dengan Busyra ID.'
						: 'Tautkan akun Anda dengan Busyra ID terverifikasi (memerlukan verifikasi ulang).'}
				</p>
			</div>
			{#if ssoEnabled && !(profile?.sso_linked ?? data.ssoLinked)}
				<button
					type="button"
					class="clay-button-secondary"
					onclick={() =>
						requireStepUp(() => {
							window.location.href = '/opsku/api/v1/auth/busyra/start?mode=link';
						})}
				>
					Tautkan Busyra ID
				</button>
			{/if}
		</section>
	{/if}

	<!-- API Keys -->
	<section class="clay-card space-y-4 p-5 sm:p-6">
		<div class="flex items-center gap-2.5">
			<KeyRound size={20} class="text-primary" />
			<h2 class="font-display text-lg font-bold text-foreground">Kunci API Pribadi</h2>
		</div>

		{#if createdKey}
			<div class="status-ok space-y-2 rounded-2xl p-4">
				<div class="text-sm font-bold">Kunci Baru (Hanya Ditampilkan Sekali)</div>
				<div class="flex flex-wrap items-center gap-2">
					<code class="break-all rounded-xl border border-border bg-card px-3 py-2 font-mono text-sm text-foreground">
						{createdKey}
					</code>
					<button
						type="button"
						class="clay-button-secondary"
						onclick={() => copyText('apikey', createdKey)}
					>
						{#if copiedTag === 'apikey'}<Check size={16} />{:else}<Copy size={16} />{/if}
						<span>{copiedTag === 'apikey' ? 'Tersalin' : 'Salin'}</span>
					</button>
				</div>
			</div>
		{/if}

		<form onsubmit={createApiKey} class="clay-card-elevated space-y-4 p-4">
			<div class="grid gap-4 md:grid-cols-2">
				<label class="space-y-1.5">
					<span class="text-sm font-semibold text-foreground">Nama Kunci</span>
					<input
						type="text"
						class="clay-input"
						required
						bind:value={keyName}
						placeholder="mis. cli-laptop"
					/>
				</label>
				<div class="space-y-1.5">
					<span class="block text-sm font-semibold text-foreground">Masa Berlaku</span>
					<ChoiceCards label="Masa berlaku kunci" options={TTL_OPTIONS} bind:value={keyTtl} columns="grid-cols-3" />
				</div>
			</div>

			<div class="space-y-2">
				<span class="block text-sm font-semibold text-foreground">Scope Diizinkan</span>
				<div class="flex flex-wrap gap-2">
					{#each availableScopes as sc (sc)}
						{@const active = keyScopes.includes(sc)}
						<button
							type="button"
							aria-pressed={active}
							onclick={() => toggleScope(sc)}
							class="min-h-[44px] rounded-2xl border px-3.5 py-1.5 font-mono text-xs font-semibold transition {active
								? 'border-primary bg-card text-primary ring-2 ring-primary'
								: 'border-[var(--control-border)] bg-card text-muted-foreground hover:text-foreground'}"
						>
							{sc}
						</button>
					{/each}
				</div>
			</div>

			<button type="submit" class="clay-button-primary" disabled={keyBusy}>
				<Plus size={16} />
				<span>{keyBusy ? 'Membuat...' : 'Buat Kunci API'}</span>
			</button>
		</form>

		{#if keys.length === 0}
			<p class="text-sm text-muted-foreground">Belum ada kunci API pribadi yang dibuat.</p>
		{:else}
			<div class="space-y-2.5">
				{#each keys as k (k.id)}
					<div class="clay-card-elevated flex flex-wrap items-center justify-between gap-3 p-4">
						<div class="min-w-0 space-y-1">
							<div class="flex flex-wrap items-center gap-2">
								<span class="font-bold text-foreground">{k.name}</span>
								<code class="rounded-lg bg-card px-2 py-0.5 font-mono text-xs text-muted-foreground">{k.prefix}...</code>
								{#if k.revoked_at}
									<span class="status-danger rounded-full px-2 py-0.5 text-xs font-semibold">Dicabut</span>
								{/if}
							</div>
							<div class="font-mono text-xs text-muted-foreground">
								scopes: {k.scopes.join(', ')} · max: {k.max_role}
							</div>
							<div class="text-xs text-muted-foreground">
								Kedaluwarsa: {fmtTs(k.expires_at)} · Terakhir dipakai: {fmtTs(k.last_used_at)}
							</div>
						</div>

						{#if !k.revoked_at}
							{#if confirmRevokeId === k.id}
								<div class="flex items-center gap-2">
									<button type="button" class="clay-button-danger" onclick={() => revokeApiKey(k.id)}>
										Ya, Cabut
									</button>
									<button type="button" class="clay-button-secondary" onclick={() => (confirmRevokeId = null)}>
										Batal
									</button>
								</div>
							{:else}
								<button
									type="button"
									class="clay-button-danger"
									onclick={() => (confirmRevokeId = k.id)}
								>
									<Trash2 size={16} />
									<span>Cabut</span>
								</button>
							{/if}
						{/if}
					</div>
				{/each}
			</div>
		{/if}
	</section>

	<!-- PWA Install & Offline Status -->
	<section class="clay-card space-y-4 p-5 sm:p-6">
		<div class="flex flex-wrap items-center justify-between gap-3">
			<div class="flex items-center gap-2.5">
				<Smartphone size={20} class="text-primary" />
				<h2 class="font-display text-lg font-bold text-foreground">Aplikasi Web (PWA)</h2>
			</div>
			<span class="rounded-full px-3 py-1 text-xs font-semibold uppercase {pwa.offline ? 'status-warn' : 'status-ok'}">
				{pwa.offline ? 'Offline' : 'Online'}
			</span>
		</div>
		<p class="text-sm text-muted-foreground">
			OpsKu terdaftar secara ketat hanya di cakupan <code class="font-mono text-foreground">/opsku/</code> tanpa menyimpan halaman privat atau API ke perangkat.
		</p>
		<dl class="grid gap-3 sm:grid-cols-3">
			<div class="clay-card-elevated p-3.5">
				<dt class="text-xs font-semibold uppercase text-muted-foreground">Service Worker</dt>
				<dd class="mt-1 font-mono text-xs font-bold text-foreground">
					{pwa.registered ? (pwa.scope ?? '/opsku/') : pwa.supported ? 'Menyiapkan...' : 'Tidak didukung'}
				</dd>
			</div>
			<div class="clay-card-elevated p-3.5">
				<dt class="text-xs font-semibold uppercase text-muted-foreground">Mode Tampilan</dt>
				<dd class="mt-1 text-sm font-semibold text-foreground">
					{pwa.installed ? 'Terpasang (Standalone)' : 'Browser Web'}
				</dd>
			</div>
			<div class="clay-card-elevated p-3.5">
				<dt class="text-xs font-semibold uppercase text-muted-foreground">Pembaruan</dt>
				<dd class="mt-1 text-sm font-semibold text-foreground">
					{pwa.updateAvailable ? 'Versi baru siap' : 'Mutakhir'}
				</dd>
			</div>
		</dl>
		<div class="flex flex-wrap gap-2">
			{#if pwa.installPromptReady && !pwa.installed}
				<button type="button" class="clay-button-primary" onclick={() => pwa.promptInstall()}>
					<Download size={16} />
					<span>Pasang Aplikasi OpsKu</span>
				</button>
			{/if}
			{#if pwa.updateAvailable}
				<button type="button" class="clay-button-secondary" disabled={pwa.updating} onclick={() => pwa.applyUpdate()}>
					<RefreshCw size={16} class={pwa.updating ? 'animate-spin' : ''} />
					<span>{pwa.updating ? 'Memuat...' : 'Aktifkan Pembaruan'}</span>
				</button>
			{/if}
		</div>
	</section>
</div>

<StepUpModal
	bind:open={stepUpOpen}
	totpEnabled={profile?.totp_enabled ?? data.totpEnabled}
	onVerified={onStepUpDone}
/>
