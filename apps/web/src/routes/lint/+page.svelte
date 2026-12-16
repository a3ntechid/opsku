<script lang="ts">
	import { ShieldCheck, CheckCircle2, AlertTriangle, XCircle, Eraser } from '@lucide/svelte';
	import { api, ApiError, type ComposeLintReport } from '$lib/api';

	let yaml = $state('');
	let busy = $state(false);
	let err = $state('');
	let report = $state<ComposeLintReport | null>(null);

	const SAMPLE_YAML = `services:
  app:
    image: ghcr.io/busyra-tech/app:1.0.0
    ports:
      - "127.0.0.1:8080:8080"
  db:
    image: postgres:17-alpine
    ports:
      - "127.0.0.1:5432:5432"
    environment:
      - POSTGRES_PASSWORD=\${DB_PASSWORD}
`;

	async function runLint(e: SubmitEvent) {
		e.preventDefault();
		if (busy || !yaml.trim()) return;
		busy = true;
		err = '';
		try {
			report = await api<ComposeLintReport>('/compose/lint', {
				method: 'POST',
				body: JSON.stringify({ yaml })
			});
		} catch (e) {
			err = e instanceof ApiError ? e.message : 'Gagal menjalankan Compose Security Linter.';
		} finally {
			busy = false;
		}
	}
</script>

<svelte:head>
	<title>Compose Security Linter — OpsKu</title>
</svelte:head>

<div class="space-y-6">
	<div>
		<h1 class="font-display text-2xl font-bold text-foreground sm:text-3xl">
			Compose Security Linter
		</h1>
		<p class="mt-1 text-sm text-muted-foreground">
			Pemeriksaan statis tanpa efek samping untuk mendeteksi port DB publik (<code>0.0.0.0</code>), mode <code>privileged: true</code>, kredensial default, mount <code>docker.sock</code> RW, dan tag <code>:latest</code>.
		</p>
	</div>

	{#if err}
		<div class="status-danger rounded-2xl px-4 py-3 text-sm" role="alert">{err}</div>
	{/if}

	<form onsubmit={runLint} class="clay-card space-y-4 p-5 sm:p-6">
		<div class="flex flex-wrap items-center justify-between gap-2">
			<label for="compose-yaml" class="text-sm font-bold text-foreground">
				Konten Docker Compose YAML
			</label>
			<div class="flex flex-wrap gap-2">
				<button
					type="button"
					class="clay-button-secondary"
					onclick={() => (yaml = SAMPLE_YAML)}
				>
					Muat Contoh Aman
				</button>
				<button
					type="button"
					class="clay-button-secondary"
					onclick={() => {
						yaml = '';
						report = null;
						err = '';
					}}
				>
					<Eraser size={15} />
					<span>Bersihkan</span>
				</button>
			</div>
		</div>

		<textarea
			id="compose-yaml"
			class="clay-input min-h-[240px] resize-y font-mono text-xs leading-relaxed"
			required
			bind:value={yaml}
			placeholder="Tempel isi docker-compose.yml di sini..."
		></textarea>

		<div class="flex justify-end">
			<button type="submit" class="clay-button-primary" disabled={busy || !yaml.trim()}>
				<ShieldCheck size={16} />
				<span>{busy ? 'Memeriksa...' : 'Periksa Keamanan Compose'}</span>
			</button>
		</div>
	</form>

	{#if report}
		<section class="clay-card space-y-4 p-5 sm:p-6" aria-live="polite">
			<div class="flex flex-wrap items-center justify-between gap-3">
				<div class="flex items-center gap-2.5">
					{#if report.passed}
						<span class="status-ok inline-flex items-center gap-2 rounded-full px-3 py-1 text-sm font-bold">
							<CheckCircle2 size={16} />
							<span>Lulus Pemeriksaan Keamanan</span>
						</span>
					{:else}
						<span class="status-danger inline-flex items-center gap-2 rounded-full px-3 py-1 text-sm font-bold">
							<XCircle size={16} />
							<span>Diblokir oleh Linter Keamanan</span>
						</span>
					{/if}
				</div>
				<div class="flex items-center gap-3 font-mono text-xs tabular-nums">
					<span class="text-foreground">Error: {report.error_count}</span>
					<span class="text-muted-foreground">Warning: {report.warn_count}</span>
				</div>
			</div>

			{#if report.findings.length === 0}
				<div class="clay-card-elevated p-4 text-sm text-muted-foreground">
					Tidak ada pelanggaran aturan keamanan ditemukan.
				</div>
			{:else}
				<div class="grid gap-3">
					{#each report.findings as f, idx (`${f.line}-${f.rule}-${idx}`)}
						{@const isErr = f.severity === 'error'}
						<article class="clay-card-elevated flex flex-col gap-1.5 p-4">
							<div class="flex flex-wrap items-center gap-2">
								<span
									class="inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-xs font-semibold uppercase {isErr
										? 'status-danger'
										: 'status-warn'}"
								>
									{#if isErr}
										<XCircle size={12} />
									{:else}
										<AlertTriangle size={12} />
									{/if}
									<span>{f.severity}</span>
								</span>
								<span class="font-mono text-xs font-bold text-foreground">{f.rule}</span>
								<span class="font-mono text-xs text-muted-foreground">Baris {f.line}</span>
							</div>
							<p class="text-sm text-foreground">{f.message}</p>
						</article>
					{/each}
				</div>
			{/if}
		</section>
	{/if}
</div>
