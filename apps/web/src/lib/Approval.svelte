<script lang="ts">
	import { onDestroy } from 'svelte';
	import { ShieldAlert, X, CheckCircle2, XCircle } from '@lucide/svelte';
	import { api, ApiError } from '$lib/api';

	export interface ActionRequestSummary {
		id: string;
		requester_actor: string;
		requester_user_id: string | null;
		node_id: string | null;
		node_name: string | null;
		node_env: string | null;
		action_scope: string;
		resource_id: string;
		params_hash: string;
		params: Record<string, unknown>;
		target_revision: number;
		reason: string;
		status: 'awaiting_approval' | 'approved' | 'rejected' | 'expired' | 'executed' | string;
		rejected_by_actor: string | null;
		rejected_reason: string | null;
		expires_at: number;
		created_at: number;
		approval_id: string | null;
		issued_by_actor: string | null;
		approval_expires_at: number | null;
		approval_consumed_at: number | null;
		approval_reason: string | null;
	}

	let {
		open = $bindable(false),
		mode = 'approve',
		requestItem = null,
		onDone,
		onNeedStepUp
	}: {
		open: boolean;
		mode: 'approve' | 'reject';
		requestItem: ActionRequestSummary | null;
		onDone?: () => void | Promise<void>;
		onNeedStepUp?: () => void;
	} = $props();

	let typedName = $state('');
	let reason = $state('');
	let busy = $state(false);
	let err = $state('');
	let dialogEl: HTMLDivElement | undefined = $state();
	let prevFocus: HTMLElement | null = null;

	let nameMatches = $derived(
		mode === 'reject' ||
			(requestItem !== null && typedName.trim() === requestItem.resource_id)
	);
	let reasonValid = $derived(reason.trim().length >= 3 && reason.trim().length <= 500);
	let canSubmit = $derived(!busy && requestItem !== null && nameMatches && reasonValid);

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
		typedName = '';
		reason = '';
		err = '';
		prevFocus?.focus();
	}

	$effect(() => {
		if (open) {
			prevFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
			typedName = '';
			reason = '';
			err = '';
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

	async function handleSubmit(e: SubmitEvent) {
		e.preventDefault();
		if (!canSubmit || !requestItem) return;
		busy = true;
		err = '';
		try {
			if (mode === 'approve') {
				await api('/approvals', {
					method: 'POST',
					body: JSON.stringify({
						request_id: requestItem.id,
						typed_name: typedName.trim(),
						reason: reason.trim()
					})
				});
			} else {
				await api(`/action-requests/${encodeURIComponent(requestItem.id)}/reject`, {
					method: 'POST',
					body: JSON.stringify({ reason: reason.trim() })
				});
			}
			await onDone?.();
			close();
		} catch (e) {
			if (e instanceof ApiError) {
				if (e.status === 403 && e.message.toLowerCase().includes('reauthentication')) {
					close();
					onNeedStepUp?.();
					return;
				}
				err = e.message;
			} else {
				err = 'Permintaan gagal diproses.';
			}
		} finally {
			busy = false;
		}
	}
</script>

<svelte:window onkeydown={onKeydown} />

{#if open && requestItem}
	<div
		use:portal
		class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4"
		role="presentation"
	>
		<div
			bind:this={dialogEl}
			role="dialog"
			aria-modal="true"
			aria-labelledby="approval-modal-title"
			tabindex="-1"
			class="clay-card max-h-[90dvh] w-full max-w-lg overflow-y-auto p-6"
		>
			<div class="mb-4 flex items-start justify-between gap-3">
				<div class="flex items-center gap-2.5">
					<span class="clay-brand-pill inline-flex h-10 w-10 shrink-0 items-center justify-center">
						<ShieldAlert size={20} />
					</span>
					<div>
						<h2 id="approval-modal-title" class="text-lg font-bold text-foreground">
							{mode === 'approve' ? 'Setujui Aksi Produksi' : 'Tolak Permintaan Produksi'}
						</h2>
						<p class="text-xs text-muted-foreground">
							Wajib sesi admin terverifikasi ulang (5 menit).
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

			<div class="clay-card-elevated mb-4 space-y-2 p-4 text-sm">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<span class="font-semibold text-foreground">{requestItem.action_scope}</span>
					<span class="rounded-full bg-card px-2.5 py-0.5 text-xs font-semibold uppercase text-primary">
						{requestItem.node_env ?? 'prod'} · rev {requestItem.target_revision}
					</span>
				</div>
				<div class="text-xs text-muted-foreground">
					Target:
					<span class="font-mono font-semibold text-foreground">{requestItem.resource_id}</span>
					{#if requestItem.node_name}
						<span>({requestItem.node_name})</span>
					{/if}
				</div>
				<div class="text-xs text-muted-foreground">
					Pengusul: <span class="font-mono text-foreground">{requestItem.requester_actor}</span>
				</div>
				<div class="text-xs text-muted-foreground">
					Alasan pengusul: <span class="text-foreground">{requestItem.reason}</span>
				</div>
				<div class="text-xs text-muted-foreground">
					Hash parameter:
					<span class="break-all font-mono tabular-nums text-foreground">
						{requestItem.params_hash.slice(0, 24)}...
					</span>
				</div>
			</div>

			{#if err}
				<div class="status-danger mb-4 rounded-2xl px-3.5 py-2.5 text-sm" role="alert">
					{err}
				</div>
			{/if}

			<form onsubmit={handleSubmit} class="space-y-4">
				{#if mode === 'approve'}
					<label class="block space-y-1.5">
						<span class="text-sm font-semibold text-foreground">
							Ketik ulang nama target:
							<span class="font-mono text-primary">{requestItem.resource_id}</span>
						</span>
						<input
							type="text"
							class="clay-input font-mono"
							required
							autocomplete="off"
							bind:value={typedName}
							placeholder={requestItem.resource_id}
						/>
					</label>
				{/if}

				<label class="block space-y-1.5">
					<span class="text-sm font-semibold text-foreground">
						{mode === 'approve' ? 'Alasan Persetujuan' : 'Alasan Penolakan'}
					</span>
					<textarea
						class="clay-input min-h-[88px] resize-y"
						required
						minlength="3"
						maxlength="500"
						bind:value={reason}
						placeholder={mode === 'approve'
							? 'Contoh: Perubahan sudah ditinjau dan aman diterapkan.'
							: 'Contoh: Jadwal pemeliharaan belum disetujui.'}
					></textarea>
				</label>

				<div class="flex flex-wrap justify-end gap-2 pt-1">
					<button type="button" class="clay-button-secondary" onclick={close}>Batal</button>
					<button
						type="submit"
						class={mode === 'approve' ? 'clay-button-primary' : 'clay-button-secondary'}
						disabled={!canSubmit}
					>
						{#if mode === 'approve'}
							<CheckCircle2 size={16} />
							<span>{busy ? 'Memproses...' : 'Terbitkan Persetujuan (5m)'}</span>
						{:else}
							<XCircle size={16} />
							<span>{busy ? 'Menolak...' : 'Tolak Permintaan'}</span>
						{/if}
					</button>
				</div>
			</form>
		</div>
	</div>
{/if}
