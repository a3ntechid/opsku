<script lang="ts">
	import { WifiOff, Download, RefreshCw, X } from '@lucide/svelte';
	import { pwa } from '#lib/pwa.svelte';
</script>

{#if pwa.offline || (pwa.updateAvailable && !pwa.updateDismissed) || (pwa.installPromptReady && !pwa.installed && !pwa.installDismissed)}
	<div class="space-y-2 border-b border-border bg-elevated px-4 py-2.5 lg:px-8" role="region" aria-label="Status aplikasi dan koneksi">
		{#if pwa.offline}
			<div class="status-warn flex items-center gap-2 rounded-2xl px-3.5 py-2 text-xs sm:text-sm" role="status">
				<WifiOff size={16} class="shrink-0" />
				<span>Anda sedang offline. Halaman privat tidak disimpan di perangkat.</span>
			</div>
		{/if}

		{#if pwa.updateAvailable && !pwa.updateDismissed}
			<div class="clay-card flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-sm">
				<div class="flex items-center gap-2 text-foreground">
					<RefreshCw size={16} class="shrink-0 text-primary" />
					<span>Versi baru Konsol OpsKu siap diaktifkan.</span>
				</div>
				<div class="flex items-center gap-2">
					<button
						type="button"
						class="clay-button-primary min-h-[44px] px-3 py-1.5 text-xs"
						disabled={pwa.updating}
						onclick={() => pwa.applyUpdate()}
					>
						{pwa.updating ? 'Memuat...' : 'Muat Ulang'}
					</button>
					<button
						type="button"
						class="clay-button-secondary min-h-[44px] min-w-[44px] !p-0"
						aria-label="Tutup pemberitahuan pembaruan"
						onclick={() => pwa.dismissUpdate()}
					>
						<X size={16} />
					</button>
				</div>
			</div>
		{/if}

		{#if pwa.installPromptReady && !pwa.installed && !pwa.installDismissed}
			<div class="clay-card flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-sm">
				<div class="flex items-center gap-2 text-foreground">
					<Download size={16} class="shrink-0 text-primary" />
					<span>Pasang OpsKu sebagai aplikasi desktop/seluler (scope <code>/opsku/</code>).</span>
				</div>
				<div class="flex items-center gap-2">
					<button
						type="button"
						class="clay-button-primary min-h-[44px] px-3 py-1.5 text-xs"
						onclick={() => pwa.promptInstall()}
					>
						Pasang Aplikasi
					</button>
					<button
						type="button"
						class="clay-button-secondary min-h-[44px] min-w-[44px] !p-0"
						aria-label="Tutup tawaran pemasangan"
						onclick={() => pwa.dismissInstall()}
					>
						<X size={16} />
					</button>
				</div>
			</div>
		{/if}
	</div>
{/if}
