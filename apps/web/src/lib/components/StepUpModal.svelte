<script lang="ts">
	import { onDestroy } from 'svelte';
	import { X, ShieldCheck } from '@lucide/svelte';
	import { api, ApiError } from '$lib/api';

	let {
		open = $bindable(false),
		totpEnabled = false,
		onVerified
	}: {
		open: boolean;
		totpEnabled?: boolean;
		onVerified?: () => void | Promise<void>;
	} = $props();

	let step = $state<'password' | 'totp'>('password');
	let useRecovery = $state(false);
	let password = $state('');
	let code = $state('');
	let busy = $state(false);
	let err = $state('');
	let dialogEl: HTMLDivElement | undefined = $state();
	let prevFocus: HTMLElement | null = null;

	function portal(node: HTMLElement) {
		document.body.appendChild(node);
		return {
			destroy() {
				node.remove();
			}
		};
	}

	function close() {
		open = false;
		step = 'password';
		useRecovery = false;
		password = '';
		code = '';
		err = '';
		prevFocus?.focus();
	}

	$effect(() => {
		if (open) {
			prevFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
			queueMicrotask(() => dialogEl?.focus());
		}
	});

	onDestroy(() => {
		prevFocus?.focus();
	});

	function onKeydown(e: KeyboardEvent) {
		if (e.key === 'Escape' && open) {
			e.preventDefault();
			close();
		}
	}

	async function submitPassword(e: SubmitEvent) {
		e.preventDefault();
		if (busy) return;
		err = '';
		busy = true;
		try {
			const res = await api<{ ok?: boolean; totp_required?: boolean }>('/auth/reauth', {
				method: 'POST',
				body: JSON.stringify({ password })
			});
			password = '';
			if (res?.totp_required) {
				step = 'totp';
				return;
			}
			await onVerified?.();
			close();
		} catch (e) {
			err = e instanceof ApiError ? e.message : 'Verifikasi ulang gagal.';
		} finally {
			busy = false;
		}
	}

	async function submitTotp(e: SubmitEvent) {
		e.preventDefault();
		if (busy) return;
		err = '';
		busy = true;
		try {
			const body = useRecovery
				? { recovery_code: code.trim() }
				: { code: code.trim() };
			await api<{ ok?: boolean }>('/auth/totp/verify', {
				method: 'POST',
				body: JSON.stringify(body)
			});
			code = '';
			await onVerified?.();
			close();
		} catch (e) {
			err = e instanceof ApiError ? e.message : 'Kode verifikasi tidak valid.';
		} finally {
			busy = false;
		}
	}
</script>

<svelte:window onkeydown={onKeydown} />

{#if open}
	<div
		use:portal
		class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4"
		role="presentation"
	>
		<div
			bind:this={dialogEl}
			role="dialog"
			aria-modal="true"
			aria-labelledby="stepup-title"
			tabindex="-1"
			class="clay-card w-full max-w-md p-6"
		>
			<div class="mb-4 flex items-start justify-between gap-3">
				<div class="flex items-center gap-2.5">
					<span class="clay-brand-pill inline-flex h-10 w-10 items-center justify-center">
						<ShieldCheck size={20} />
					</span>
					<div>
						<h2 id="stepup-title" class="text-lg font-bold text-foreground">
							Verifikasi Ulang Keamanan
						</h2>
						<p class="text-xs text-muted-foreground">
							Aksi sensitif memerlukan autentikasi ulang (berlaku 5 menit).
						</p>
					</div>
				</div>
				<button
					type="button"
					class="clay-button-secondary !min-h-[44px] !min-w-[44px] !p-0"
					aria-label="Tutup dialog"
					onclick={close}
				>
					<X size={18} />
				</button>
			</div>

			{#if err}
				<div class="status-danger mb-4 rounded-2xl px-3.5 py-2.5 text-sm" role="alert">
					{err}
				</div>
			{/if}

			{#if step === 'password'}
				<form onsubmit={submitPassword} class="space-y-4">
					<label class="block space-y-1.5">
						<span class="text-sm font-semibold text-foreground">Kata Sandi Saat Ini</span>
						<input
							type="password"
							class="clay-input"
							autocomplete="current-password"
							required
							bind:value={password}
							placeholder="Masukkan kata sandi"
						/>
					</label>
					{#if totpEnabled}
						<p class="text-xs text-muted-foreground">
							Setelah kata sandi terverifikasi, Anda akan diminta kode 2FA.
						</p>
					{/if}
					<div class="flex justify-end gap-2">
						<button type="button" class="clay-button-secondary" onclick={close}>Batal</button>
						<button type="submit" class="clay-button-primary" disabled={busy}>
							{busy ? 'Memverifikasi...' : 'Lanjutkan'}
						</button>
					</div>
				</form>
			{:else}
				<form onsubmit={submitTotp} class="space-y-4">
					<label class="block space-y-1.5">
						<span class="text-sm font-semibold text-foreground">
							{useRecovery ? 'Kode Pemulihan' : 'Kode 2FA (6 Digit)'}
						</span>
						<input
							type="text"
							class="clay-input font-mono tabular-nums"
							inputmode={useRecovery ? 'text' : 'numeric'}
							autocomplete="one-time-code"
							required
							bind:value={code}
							placeholder={useRecovery ? 'XXXXX-XXXXX' : '123456'}
						/>
					</label>
					<button
						type="button"
						class="text-sm font-medium text-primary underline underline-offset-2"
						onclick={() => {
							useRecovery = !useRecovery;
							code = '';
							err = '';
						}}
					>
						{useRecovery ? 'Gunakan kode autentikator 6 digit' : 'Gunakan kode pemulihan'}
					</button>
					<div class="flex justify-end gap-2">
						<button type="button" class="clay-button-secondary" onclick={close}>Batal</button>
						<button type="submit" class="clay-button-primary" disabled={busy}>
							{busy ? 'Memverifikasi...' : 'Konfirmasi'}
						</button>
					</div>
				</form>
			{/if}
		</div>
	</div>
{/if}
