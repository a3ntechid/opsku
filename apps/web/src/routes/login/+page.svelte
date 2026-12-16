<script lang="ts">
	import { untrack } from 'svelte';
	import { goto } from '$app/navigation';
	import { Sun, Moon, ShieldCheck, KeyRound, ArrowRight } from '@lucide/svelte';
	import { api, ApiError } from '$lib/api';
	import { theme } from '$lib/theme.svelte';
	import OpsKuMark from '$lib/components/OpsKuMark.svelte';

	let { data } = $props();

	let mode = $state<'setup' | 'login' | 'totp'>(
		untrack(() =>
			!data.initialized && !data.statusUnavailable
				? 'setup'
				: data.step === 'totp'
					? 'totp'
					: 'login'
		)
	);

	let setupCode = $state('');
	let name = $state('');
	let email = $state('');
	let password = $state('');
	let totpCode = $state('');
	let useRecovery = $state(false);
	let busy = $state(false);
	let err = $state('');
	let notice = $state('');

	async function handleBootstrap(e: SubmitEvent) {
		e.preventDefault();
		if (busy) return;
		err = '';
		notice = '';
		busy = true;
		try {
			await api('/auth/bootstrap', {
				method: 'POST',
				body: JSON.stringify({
					setup_code: setupCode.trim(),
					name: name.trim(),
					email: email.trim(),
					password
				})
			});
			setupCode = '';
			password = '';
			mode = 'login';
			notice = 'Akun administrator awal berhasil dibuat. Silakan masuk.';
		} catch (e) {
			err = formatError(e);
		} finally {
			busy = false;
		}
	}

	async function handleLogin(e: SubmitEvent) {
		e.preventDefault();
		if (busy) return;
		err = '';
		notice = '';
		busy = true;
		try {
			const res = await api<{ ok?: boolean; totp_required?: boolean }>('/auth/login', {
				method: 'POST',
				body: JSON.stringify({ email: email.trim(), password })
			});
			password = '';
			if (res?.totp_required) {
				mode = 'totp';
				totpCode = '';
				return;
			}
			await goto(data.next, { invalidateAll: true });
		} catch (e) {
			err = formatError(e);
		} finally {
			busy = false;
		}
	}

	async function handleTotp(e: SubmitEvent) {
		e.preventDefault();
		if (busy) return;
		err = '';
		notice = '';
		busy = true;
		try {
			const body = useRecovery
				? { recovery_code: totpCode.trim() }
				: { code: totpCode.trim() };
			await api('/auth/totp/verify', {
				method: 'POST',
				body: JSON.stringify(body)
			});
			totpCode = '';
			await goto(data.next, { invalidateAll: true });
		} catch (e) {
			err = formatError(e);
		} finally {
			busy = false;
		}
	}

	function formatError(e: unknown): string {
		if (e instanceof ApiError) {
			if (e.status === 429) {
				return e.retryAfter
					? `Terlalu banyak percobaan. Coba lagi dalam ${e.retryAfter} detik.`
					: 'Terlalu banyak percobaan. Silakan tunggu sebentar.';
			}
			if (e.status === 401) return 'Kredensial atau kode verifikasi tidak valid.';
			if (e.status === 409) return 'Sistem sudah diinisialisasi sebelumnya.';
			if (e.status === 503) return 'Layanan autentikasi sedang tidak tersedia.';
			return e.message;
		}
		return 'Tidak dapat menghubungi server OpsKu.';
	}
</script>

<svelte:head>
	<title>{mode === 'setup' ? 'Setup Awal' : mode === 'totp' ? 'Verifikasi 2FA' : 'Masuk'} — OpsKu</title>
</svelte:head>

<div class="relative flex min-h-dvh flex-col items-center justify-center px-4 py-10">
	<div class="absolute right-4 top-4">
		<button
			type="button"
			class="clay-button-secondary !min-h-[44px] !min-w-[44px] !p-0"
			aria-label={theme.isDark ? 'Beralih ke tema terang' : 'Beralih ke tema gelap'}
			onclick={() => theme.toggle()}
		>
			{#if theme.isDark}
				<Sun size={18} />
			{:else}
				<Moon size={18} />
			{/if}
		</button>
	</div>

	<main class="clay-card w-full max-w-md space-y-6 p-6 sm:p-8">
		<div class="space-y-2">
			<div class="clay-brand-pill inline-flex items-center gap-2.5 px-3.5 py-2">
				<OpsKuMark size={20} />
				<span class="font-display text-base font-bold text-foreground">OpsKu</span>
			</div>
			<h1 class="font-display text-2xl font-bold text-foreground">
				{#if mode === 'setup'}
					Inisialisasi Administrator
				{:else if mode === 'totp'}
					Verifikasi Dua Faktor
				{:else}
					Masuk ke Konsol
				{/if}
			</h1>
			<p class="text-sm text-muted-foreground">
				{#if mode === 'setup'}
					Masukkan kode setup sekali pakai dari server Core untuk membuat akun admin pertama.
				{:else if mode === 'totp'}
					Masukkan kode autentikator 6 digit atau kode pemulihan sekali pakai Anda.
				{:else}
					Kelola armada server, stack, dan keamanan melalui koneksi terautentikasi.
				{/if}
			</p>
		</div>

		{#if data.statusUnavailable}
			<div class="status-danger rounded-2xl px-4 py-3 text-sm" role="alert">
				Status layanan autentikasi tidak dapat dimuat. Pastikan <code>opsku-core</code> aktif.
			</div>
		{/if}

		{#if notice}
			<div class="status-ok rounded-2xl px-4 py-3 text-sm" role="status">
				{notice}
			</div>
		{/if}

		{#if err}
			<div class="status-danger rounded-2xl px-4 py-3 text-sm" role="alert">
				{err}
			</div>
		{/if}

		{#if mode === 'setup'}
			<form onsubmit={handleBootstrap} class="space-y-4">
				<label class="block space-y-1.5">
					<span class="text-sm font-semibold text-foreground">Kode Setup Sekali Pakai</span>
					<input
						type="text"
						class="clay-input font-mono"
						required
						autocomplete="off"
						bind:value={setupCode}
						placeholder="Dari perintah opsku-core setup-code"
					/>
				</label>
				<label class="block space-y-1.5">
					<span class="text-sm font-semibold text-foreground">Nama Lengkap</span>
					<input
						type="text"
						class="clay-input"
						required
						autocomplete="name"
						bind:value={name}
						placeholder="Administrator OpsKu"
					/>
				</label>
				<label class="block space-y-1.5">
					<span class="text-sm font-semibold text-foreground">Email</span>
					<input
						type="email"
						class="clay-input"
						required
						autocomplete="email"
						bind:value={email}
						placeholder="admin@domain.id"
					/>
				</label>
				<label class="block space-y-1.5">
					<span class="text-sm font-semibold text-foreground">Kata Sandi (12–128 karakter)</span>
					<input
						type="password"
						class="clay-input"
						required
						minlength={12}
						maxlength={128}
						autocomplete="new-password"
						bind:value={password}
						placeholder="Minimal 12 karakter"
					/>
				</label>
				<button type="submit" class="clay-button-primary w-full" disabled={busy || data.statusUnavailable}>
					<KeyRound size={16} />
					<span>{busy ? 'Membuat akun...' : 'Buat Akun Admin'}</span>
				</button>
			</form>
		{:else if mode === 'totp'}
			<form onsubmit={handleTotp} class="space-y-4">
				<label class="block space-y-1.5">
					<span class="text-sm font-semibold text-foreground">
						{useRecovery ? 'Kode Pemulihan' : 'Kode 2FA (6 Digit)'}
					</span>
					<input
						type="text"
						class="clay-input font-mono tabular-nums"
						required
						inputmode={useRecovery ? 'text' : 'numeric'}
						autocomplete="one-time-code"
						bind:value={totpCode}
						placeholder={useRecovery ? 'XXXXX-XXXXX' : '123456'}
					/>
				</label>

				<div class="flex flex-wrap items-center justify-between gap-2 text-sm">
					<button
						type="button"
						class="min-h-[44px] font-medium text-primary underline underline-offset-2"
						onclick={() => {
							useRecovery = !useRecovery;
							totpCode = '';
							err = '';
						}}
					>
						{useRecovery ? 'Pakai kode autentikator' : 'Pakai kode pemulihan'}
					</button>
					<button
						type="button"
						class="min-h-[44px] font-medium text-muted-foreground underline underline-offset-2"
						onclick={() => {
							mode = 'login';
							totpCode = '';
							err = '';
						}}
					>
						Kembali ke masuk
					</button>
				</div>

				<button type="submit" class="clay-button-primary w-full" disabled={busy}>
					<ShieldCheck size={16} />
					<span>{busy ? 'Memverifikasi...' : 'Verifikasi & Masuk'}</span>
				</button>
			</form>
		{:else}
			<form onsubmit={handleLogin} class="space-y-4">
				<label class="block space-y-1.5">
					<span class="text-sm font-semibold text-foreground">Email</span>
					<input
						type="email"
						class="clay-input"
						required
						autocomplete="email"
						bind:value={email}
						placeholder="nama@domain.id"
					/>
				</label>
				<label class="block space-y-1.5">
					<span class="text-sm font-semibold text-foreground">Kata Sandi</span>
					<input
						type="password"
						class="clay-input"
						required
						autocomplete="current-password"
						bind:value={password}
						placeholder="Masukkan kata sandi"
					/>
				</label>
				<button type="submit" class="clay-button-primary w-full" disabled={busy || data.statusUnavailable}>
					<span>{busy ? 'Memproses...' : 'Masuk'}</span>
					<ArrowRight size={16} />
				</button>
			</form>

			{#if data.ssoEnabled}
				<div class="border-t border-border pt-4">
					<a href="/opsku/api/v1/auth/busyra/start" rel="external" data-sveltekit-reload class="clay-button-secondary w-full">
						<span>Masuk dengan Busyra ID</span>
					</a>
				</div>
			{/if}
		{/if}
	</main>
</div>
