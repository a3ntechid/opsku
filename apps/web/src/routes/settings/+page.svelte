<script lang="ts">
	import { onMount } from 'svelte';
	import { Users, UserPlus, MailPlus, ShieldCheck, Copy, Check } from '@lucide/svelte';
	import { api, ApiError, setCsrfToken, type AuthMeResponse, type UserSummary } from '$lib/api';
	import ChoiceCards from '$lib/components/ChoiceCards.svelte';
	import StepUpModal from '$lib/components/StepUpModal.svelte';

	let { data } = $props();

	let users = $state<UserSummary[]>([]);
	let loading = $state(true);
	let err = $state('');
	let notice = $state('');
	let reauthenticatedAt = $state<number | null>(null);
	let stepUpOpen = $state(false);
	let pendingAction: (() => void | Promise<void>) | null = null;

	// Create user form
	let newName = $state('');
	let newEmail = $state('');
	let newPassword = $state('');
	let newRole = $state('viewer');
	let newAllowShell = $state(false);
	let createBusy = $state(false);

	// Invite form
	let invEmail = $state('');
	let invRole = $state('viewer');
	let invTtl = $state('86400');
	let invToken = $state('');
	let invCopied = $state(false);
	let invBusy = $state(false);

	// Edit / disable
	let editingId = $state<string | null>(null);
	let editRole = $state('viewer');
	let editShell = $state(false);
	let confirmDisableId = $state<string | null>(null);

	const ROLE_OPTIONS = [
		{ value: 'viewer', label: 'Viewer', description: 'Baca inventaris & metrik' },
		{ value: 'operator', label: 'Operator', description: 'Operasi non-prod' },
		{ value: 'admin', label: 'Admin', description: 'Kelola user & kebijakan' }
	];

	const INVITE_TTL_OPTIONS = [
		{ value: '3600', label: '1 jam' },
		{ value: '86400', label: '24 jam' },
		{ value: '604800', label: '7 hari' }
	];

	let isReauthFresh = $derived.by(() => {
		const ts = reauthenticatedAt ?? data.reauthenticatedAt;
		if (!ts) return false;
		return Math.floor(Date.now() / 1000) - ts <= 300;
	});

	async function refresh() {
		err = '';
		try {
			const [me, res] = await Promise.all([
				api<AuthMeResponse>('/auth/me'),
				api<{ users: UserSummary[] }>('/users')
			]);
			setCsrfToken(me.csrf);
			reauthenticatedAt = me.reauthenticated_at;
			users = Array.isArray(res?.users) ? res.users : [];
		} catch (e) {
			err = e instanceof ApiError ? e.message : 'Gagal memuat daftar pengguna.';
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		refresh();
	});

	function withStepUp(fn: () => void | Promise<void>) {
		if (isReauthFresh) {
			fn();
			return;
		}
		pendingAction = fn;
		stepUpOpen = true;
	}

	async function onVerified() {
		await refresh();
		const fn = pendingAction;
		pendingAction = null;
		if (fn) await fn();
	}

	async function doCreateUser() {
		if (createBusy) return;
		err = '';
		notice = '';
		createBusy = true;
		try {
			await api('/users', {
				method: 'POST',
				body: JSON.stringify({
					name: newName.trim(),
					email: newEmail.trim(),
					password: newPassword,
					role: newRole,
					allow_shell: newAllowShell
				})
			});
			newName = '';
			newEmail = '';
			newPassword = '';
			newRole = 'viewer';
			newAllowShell = false;
			notice = 'Pengguna baru berhasil ditambahkan.';
			await refresh();
		} catch (e) {
			if (e instanceof ApiError && e.status === 403) {
				pendingAction = doCreateUser;
				stepUpOpen = true;
			} else {
				err = e instanceof ApiError ? e.message : 'Gagal membuat pengguna.';
			}
		} finally {
			createBusy = false;
		}
	}

	async function doCreateInvite() {
		if (invBusy) return;
		err = '';
		notice = '';
		invToken = '';
		invBusy = true;
		try {
			const res = await api<{ invite_token: string; email: string }>('/users/invites', {
				method: 'POST',
				body: JSON.stringify({
					email: invEmail.trim(),
					role: invRole,
					ttl_secs: Number.parseInt(invTtl, 10)
				})
			});
			invToken = res.invite_token;
			invEmail = '';
			notice = `Undangan dibuat untuk ${res.email}.`;
		} catch (e) {
			if (e instanceof ApiError && e.status === 403) {
				pendingAction = doCreateInvite;
				stepUpOpen = true;
			} else {
				err = e instanceof ApiError ? e.message : 'Gagal membuat undangan.';
			}
		} finally {
			invBusy = false;
		}
	}

	async function doSaveEdit(id: string) {
		err = '';
		notice = '';
		try {
			await api(`/users/${id}`, {
				method: 'PATCH',
				body: JSON.stringify({ role: editRole, allow_shell: editShell })
			});
			editingId = null;
			notice = 'Perubahan pengguna disimpan.';
			await refresh();
		} catch (e) {
			if (e instanceof ApiError && e.status === 403) {
				pendingAction = () => doSaveEdit(id);
				stepUpOpen = true;
			} else {
				err = e instanceof ApiError ? e.message : 'Gagal memperbarui pengguna.';
			}
		}
	}

	async function doDisableUser(id: string) {
		err = '';
		notice = '';
		try {
			await api(`/users/${id}`, { method: 'DELETE' });
			confirmDisableId = null;
			notice = 'Pengguna dinonaktifkan.';
			await refresh();
		} catch (e) {
			if (e instanceof ApiError && e.status === 403) {
				pendingAction = () => doDisableUser(id);
				stepUpOpen = true;
			} else if (e instanceof ApiError && e.status === 409) {
				err = 'Tidak dapat menonaktifkan administrator aktif terakhir.';
			} else {
				err = e instanceof ApiError ? e.message : 'Gagal menonaktifkan pengguna.';
			}
		}
	}

	async function copyInvite() {
		try {
			await navigator.clipboard.writeText(invToken);
			invCopied = true;
			setTimeout(() => (invCopied = false), 2000);
		} catch {
			err = 'Clipboard tidak tersedia.';
		}
	}
</script>

<svelte:head>
	<title>Pengaturan &amp; Pengguna — OpsKu</title>
</svelte:head>

<div class="space-y-6">
	<div class="flex flex-wrap items-end justify-between gap-3">
		<div>
			<h1 class="font-display text-2xl font-bold text-foreground sm:text-3xl">Pengaturan &amp; Pengguna</h1>
			<p class="mt-1 text-sm text-muted-foreground">
				Kelola akun lokal, peran RBAC, dan undangan SSO (khusus administrator).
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

	<!-- User List -->
	<section class="clay-card space-y-4 p-5 sm:p-6">
		<h2 class="flex items-center gap-2 font-display text-lg font-bold text-foreground">
			<Users size={18} />
			<span>Daftar Pengguna</span>
		</h2>

		{#if loading}
			<div class="h-24 animate-pulse rounded-2xl bg-elevated"></div>
		{:else}
			<div class="space-y-3">
				{#each users as u (u.id)}
					<div class="clay-card-elevated space-y-3 p-4">
						<div class="flex flex-wrap items-start justify-between gap-3">
							<div class="min-w-0">
								<div class="flex flex-wrap items-center gap-2">
									<span class="font-bold text-foreground">{u.name}</span>
									<span class="rounded-full bg-card px-2.5 py-0.5 text-xs font-semibold uppercase text-primary">
										{u.role}
									</span>
									<span
										class="rounded-full px-2.5 py-0.5 text-xs font-semibold uppercase {u.active
											? 'status-ok'
											: 'status-danger'}"
									>
										{u.active ? 'Aktif' : 'Nonaktif'}
									</span>
									{#if u.totp_enabled}
										<span class="status-ok rounded-full px-2 py-0.5 text-xs font-semibold">2FA</span>
									{/if}
								</div>
								<div class="mt-0.5 text-sm text-muted-foreground">{u.email}</div>
								<div class="mt-1 text-xs text-muted-foreground">
									Shell: {u.allow_shell ? 'Ya' : 'Tidak'} · SSO: {u.sso_linked ? 'Tertaut' : 'Belum'}
								</div>
							</div>

							<div class="flex flex-wrap items-center gap-2">
								<button
									type="button"
									class="clay-button-secondary"
									onclick={() => {
										if (editingId === u.id) {
											editingId = null;
										} else {
											editingId = u.id;
											editRole = u.role;
											editShell = u.allow_shell;
										}
									}}
								>
									{editingId === u.id ? 'Tutup' : 'Ubah'}
								</button>
								{#if u.active}
									{#if confirmDisableId === u.id}
										<button
											type="button"
											class="clay-button-danger"
											onclick={() => withStepUp(() => doDisableUser(u.id))}
										>
											Konfirmasi Nonaktif
										</button>
										<button
											type="button"
											class="clay-button-secondary"
											onclick={() => (confirmDisableId = null)}
										>
											Batal
										</button>
									{:else}
										<button
											type="button"
											class="clay-button-danger"
											onclick={() => (confirmDisableId = u.id)}
										>
											Nonaktifkan
										</button>
									{/if}
								{/if}
							</div>
						</div>

						{#if editingId === u.id}
							<div class="space-y-3 border-t border-border pt-3">
								<ChoiceCards label="Pilih peran pengguna" options={ROLE_OPTIONS} bind:value={editRole} />
								<button
									type="button"
									aria-pressed={editShell}
									onclick={() => (editShell = !editShell)}
									class="min-h-[44px] rounded-2xl border px-4 py-2 text-sm font-semibold {editShell
										? 'border-primary bg-card text-primary ring-2 ring-primary'
										: 'border-border bg-card text-muted-foreground'}"
								>
									Akses Shell (PTY): {editShell ? 'Diizinkan' : 'Dinonaktifkan'}
								</button>
								<div class="flex justify-end gap-2">
									<button type="button" class="clay-button-primary" onclick={() => withStepUp(() => doSaveEdit(u.id))}>
										Simpan Perubahan
									</button>
								</div>
							</div>
						{/if}
					</div>
				{/each}
			</div>
		{/if}
	</section>

	<div class="grid gap-6 lg:grid-cols-2">
		<!-- Create User -->
		<section class="clay-card space-y-4 p-5 sm:p-6">
			<h2 class="flex items-center gap-2 font-display text-lg font-bold text-foreground">
				<UserPlus size={18} />
				<span>Tambah Pengguna Lokal</span>
			</h2>
			<form onsubmit={(e) => { e.preventDefault(); withStepUp(doCreateUser); }} class="space-y-4">
				<label class="block space-y-1.5">
					<span class="text-sm font-semibold text-foreground">Nama</span>
					<input type="text" class="clay-input" required bind:value={newName} placeholder="Nama pengguna" />
				</label>
				<label class="block space-y-1.5">
					<span class="text-sm font-semibold text-foreground">Email</span>
					<input type="email" class="clay-input" required bind:value={newEmail} placeholder="user@domain.id" />
				</label>
				<label class="block space-y-1.5">
					<span class="text-sm font-semibold text-foreground">Kata Sandi Awal (12–128 karakter)</span>
					<input type="password" class="clay-input" required minlength={12} maxlength={128} bind:value={newPassword} />
				</label>
				<div class="space-y-1.5">
					<span class="block text-sm font-semibold text-foreground">Peran</span>
					<ChoiceCards label="Peran pengguna baru" options={ROLE_OPTIONS} bind:value={newRole} />
				</div>
				<button
					type="button"
					aria-pressed={newAllowShell}
					onclick={() => (newAllowShell = !newAllowShell)}
					class="min-h-[44px] rounded-2xl border px-4 py-2 text-sm font-semibold {newAllowShell
						? 'border-primary bg-elevated text-primary ring-2 ring-primary'
						: 'border-border bg-elevated text-muted-foreground'}"
				>
					Izinkan Shell (PTY): {newAllowShell ? 'Ya' : 'Tidak'}
				</button>
				<button type="submit" class="clay-button-primary w-full" disabled={createBusy}>
					{createBusy ? 'Menyimpan...' : 'Buat Pengguna'}
				</button>
			</form>
		</section>

		<!-- Create Invite -->
		<section class="clay-card space-y-4 p-5 sm:p-6">
			<h2 class="flex items-center gap-2 font-display text-lg font-bold text-foreground">
				<MailPlus size={18} />
				<span>Buat Undangan SSO</span>
			</h2>
			<form onsubmit={(e) => { e.preventDefault(); withStepUp(doCreateInvite); }} class="space-y-4">
				<label class="block space-y-1.5">
					<span class="text-sm font-semibold text-foreground">Email Terundang</span>
					<input type="email" class="clay-input" required bind:value={invEmail} placeholder="anggota@domain.id" />
				</label>
				<div class="space-y-1.5">
					<span class="block text-sm font-semibold text-foreground">Peran Awal</span>
					<ChoiceCards label="Peran undangan" options={ROLE_OPTIONS} bind:value={invRole} />
				</div>
				<div class="space-y-1.5">
					<span class="block text-sm font-semibold text-foreground">Masa Berlaku Undangan</span>
					<ChoiceCards label="Masa berlaku undangan" options={INVITE_TTL_OPTIONS} bind:value={invTtl} columns="grid-cols-3" />
				</div>
				<button type="submit" class="clay-button-primary w-full" disabled={invBusy}>
					{invBusy ? 'Membuat...' : 'Buat Undangan'}
				</button>
			</form>

			{#if invToken}
				<div class="status-ok space-y-2 rounded-2xl p-4">
					<div class="text-sm font-bold">Token Undangan Sekali Pakai</div>
					<div class="flex flex-wrap items-center gap-2">
						<code class="break-all rounded-xl border border-border bg-card px-3 py-2 font-mono text-xs text-foreground">
							{invToken}
						</code>
						<button type="button" class="clay-button-secondary" onclick={copyInvite}>
							{#if invCopied}<Check size={16} />{:else}<Copy size={16} />{/if}
							<span>{invCopied ? 'Tersalin' : 'Salin'}</span>
						</button>
					</div>
				</div>
			{/if}
		</section>
	</div>
</div>

<StepUpModal bind:open={stepUpOpen} totpEnabled={data.totpEnabled} onVerified={onVerified} />
