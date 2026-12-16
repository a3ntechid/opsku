<script lang="ts">
	import { onDestroy } from 'svelte';
	import { ShieldAlert, X, Send, CheckCircle2 } from '@lucide/svelte';
	import { api, ApiError } from '$lib/api';

	let {
		open = $bindable(false),
		nodeId,
		nodeName,
		method,
		params = {},
		actionLabel = '',
		onSubmitted
	}: {
		open: boolean;
		nodeId: string;
		nodeName: string;
		method: string;
		params?: Record<string, unknown>;
		actionLabel?: string;
		onSubmitted?: (requestId: string) => void | Promise<void>;
	} = $props();

	let reason = $state('');
	let busy = $state(false);
	let err = $state('');
	let createdId = $state('');
	let dialogEl: HTMLDivElement | undefined = $state();
	let prevFocus: HTMLElement | null = null;

	let validReason = $derived(reason.trim().length >= 3 && reason.trim().length <= 500);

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
		reason = '';
		err = '';
		createdId = '';
		prevFocus?.focus();
	}

	$effect(() => {
		if (open) {
			prevFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
			reason = '';
			err = '';
			createdId = '';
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

	async function submitRequest(e: SubmitEvent) {
		e.preventDefault();
		if (busy || !validReason) return;
		busy = true;
		err = '';
		try {
			const res = await api<{ request_id: string }>('/action-requests', {
				method: 'POST',
				body: JSON.stringify({
					node_id: nodeId,
					method,
					params,
					reason: reason.trim()
				})
			});
			createdId = res.request_id;
			await onSubmitted?.(res.request_id);
		} catch (e) {
			err = e instanceof ApiError ? e.message : 'Gagal mengajukan permintaan persetujuan.';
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
			aria-labelledby="prod-req-title"
			tabindex="-1"
			class="clay-card max-h-[90dvh] w-full max-w-lg overflow-y-auto p-6"
		>
			<div class="mb-4 flex items-start justify-between gap-3">
				<div class="flex items-center gap-2.5">
					<span class="clay-brand-pill inline-flex h-10 w-10 shrink-0 items-center justify-center">
						<ShieldAlert size={20} />
					</span>
					<div>
						<h2 id="prod-req-title" class="text-lg font-bold text-foreground">
							Persetujuan Produksi Diperlukan
						</h2>
						<p class="text-xs text-muted-foreground">
							Perubahan di node <span class="font-mono font-semibold">{nodeName}</span> (prod) wajib disetujui admin lain.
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

			<div class="clay-card-elevated mb-4 space-y-1.5 p-3.5 text-xs">
				<div>
					<span class="text-muted-foreground">Aksi:</span>
					<span class="font-mono font-semibold text-foreground">{actionLabel || method}</span>
				</div>
				{#if Object.keys(params).length > 0}
					<pre class="overflow-x-auto rounded-xl bg-card p-2 font-mono text-xs text-foreground">{JSON.stringify(params, null, 2)}</pre>
				{/if}
			</div>

			{#if err}
				<div class="status-danger mb-4 rounded-2xl px-3.5 py-2.5 text-sm" role="alert">
					{err}
				</div>
			{/if}

			{#if createdId}
				<div class="status-ok space-y-3 rounded-2xl p-4 text-sm">
					<div class="flex items-center gap-2 font-bold">
						<CheckCircle2 size={18} />
						<span>Permintaan Terkirim</span>
					</div>
					<p class="text-xs">
						ID Permintaan: <span class="font-mono font-semibold">{createdId}</span>. Minta admin lain menyetujui di halaman
						<a href="/opsku/audit" class="underline font-semibold">Persetujuan &amp; Audit</a>, lalu ulangi aksi ini.
					</p>
					<div class="flex justify-end gap-2">
						<a href="/opsku/audit" class="clay-button-secondary">Buka Audit</a>
						<button type="button" class="clay-button-primary" onclick={close}>Selesai</button>
					</div>
				</div>
			{:else}
				<form onsubmit={submitRequest} class="space-y-4">
					<label class="block space-y-1.5">
						<span class="text-sm font-semibold text-foreground">Alasan Perubahan Produksi</span>
						<textarea
							class="clay-input min-h-[88px] resize-y"
							required
							minlength="3"
							maxlength="500"
							bind:value={reason}
							placeholder="Jelaskan konteks perubahan atau pemeliharaan..."
						></textarea>
					</label>

					<div class="flex flex-wrap justify-end gap-2">
						<button type="button" class="clay-button-secondary" onclick={close}>Batal</button>
						<button type="submit" class="clay-button-primary" disabled={!validReason || busy}>
							<Send size={16} />
							<span>{busy ? 'Mengirim...' : 'Ajukan Persetujuan'}</span>
						</button>
					</div>
				</form>
			{/if}
		</div>
	</div>
{/if}
