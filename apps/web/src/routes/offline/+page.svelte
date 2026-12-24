<script lang="ts">
	import { WifiOff, RefreshCw } from '@lucide/svelte';
	import OpsKuMark from '#lib/components/OpsKuMark.svelte';
</script>

<svelte:head>
	<title>Offline — OpsKu</title>
</svelte:head>

<div class="flex min-h-dvh items-center justify-center p-4">
	<main class="clay-card w-full max-w-md space-y-4 p-7 text-center">
		<div class="clay-brand-pill mx-auto inline-flex items-center gap-2 px-3.5 py-2">
			<OpsKuMark size={18} />
			<span class="font-display font-bold text-foreground">OpsKu</span>
		</div>
		<div class="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-elevated text-primary">
			<WifiOff size={24} />
		</div>
		<h1 class="font-display text-xl font-bold text-foreground">Koneksi Terputus</h1>
		<p class="text-sm text-muted-foreground">
			Halaman privat tidak disimpan di perangkat. Hubungkan kembali jaringan lalu muat ulang halaman.
		</p>
		<div class="flex flex-col gap-2.5 sm:flex-row">
			<button type="button" class="clay-button-primary flex-1" onclick={() => window.location.reload()}>
				<RefreshCw size={16} />
				<span>Muat Ulang</span>
			</button>
			<a href="/opsku/dashboard" class="clay-button-secondary flex-1">
				<span>Ke Dashboard</span>
			</a>
		</div>
	</main>
</div>
