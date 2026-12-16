<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import { Terminal as XTerm } from '@xterm/xterm';
	import { FitAddon } from '@xterm/addon-fit';
	import '@xterm/xterm/css/xterm.css';
	import { Power, RotateCcw } from '@lucide/svelte';

	let {
		nodeId,
		nodeName,
		approvalId = null,
		onClose
	}: {
		nodeId: string;
		nodeName: string;
		approvalId?: string | null;
		onClose?: () => void;
	} = $props();

	let containerEl: HTMLDivElement | undefined = $state();
	let status = $state<'connecting' | 'open' | 'closed' | 'error'>('connecting');
	let statusMsg = $state('Menghubungkan sesi PTY...');

	let term: XTerm | null = null;
	let fitAddon: FitAddon | null = null;
	let ws: WebSocket | null = null;
	let resizeObs: ResizeObserver | null = null;
	const textEncoder = new TextEncoder();

	function bytesToBase64(bytes: Uint8Array): string {
		let binary = '';
		const chunkSize = 0x8000;
		for (let i = 0; i < bytes.length; i += chunkSize) {
			binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
		}
		return btoa(binary);
	}

	function base64ToBytes(b64: string): Uint8Array {
		const binary = atob(b64);
		const out = new Uint8Array(binary.length);
		for (let i = 0; i < binary.length; i++) {
			out[i] = binary.charCodeAt(i);
		}
		return out;
	}

	function sendFrame(msgType: string, payload: Record<string, unknown>) {
		if (!ws || ws.readyState !== WebSocket.OPEN) return;
		const id =
			typeof crypto !== 'undefined' && 'randomUUID' in crypto
				? crypto.randomUUID()
				: `${Date.now()}-${Math.random().toString(16).slice(2)}`;
		ws.send(
			JSON.stringify({
				v: 1,
				kind: 'stream',
				id,
				ts: new Date().toISOString(),
				type: msgType,
				payload
			})
		);
	}

	function sendResize() {
		if (!term || !fitAddon) return;
		fitAddon.fit();
		sendFrame('term.resize', {
			channel_id: '00000000-0000-0000-0000-000000000000',
			cols: Math.max(20, Math.min(400, term.cols)),
			rows: Math.max(5, Math.min(200, term.rows))
		});
	}

	function teardownSocket() {
		if (ws) {
			try {
				ws.close();
			} catch {
				// ignore socket close errors
			}
			ws = null;
		}
	}

	function connect() {
		teardownSocket();
		if (!term) return;
		status = 'connecting';
		statusMsg = `Menghubungkan ke ${nodeName}...`;

		const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
		const query = approvalId ? `?approval_id=${encodeURIComponent(approvalId)}` : '';
		const url = `${proto}//${window.location.host}/opsku/api/v1/nodes/${encodeURIComponent(nodeId)}/terminal${query}`;

		const sock = new WebSocket(url);
		ws = sock;

		sock.onopen = () => {
			if (ws !== sock) return;
			status = 'open';
			statusMsg = 'Sesi PTY aktif';
			term?.focus();
			sendResize();
		};

		sock.onmessage = (ev) => {
			if (ws !== sock || typeof ev.data !== 'string') return;
			try {
				const frame = JSON.parse(ev.data) as {
					type?: string;
					payload?: { data_b64?: string; reason?: string };
				};
				if (frame.type === 'term.data' && typeof frame.payload?.data_b64 === 'string') {
					term?.write(base64ToBytes(frame.payload.data_b64));
				} else if (frame.type === 'term.close') {
					const reason = frame.payload?.reason ?? 'eof';
					status = 'closed';
					statusMsg = `Sesi ditutup (${reason})`;
					term?.writeln(`\r\n[koneksi ditutup: ${reason}]`);
				}
			} catch {
				// ignore malformed frame
			}
		};

		sock.onerror = () => {
			if (ws !== sock) return;
			status = 'error';
			statusMsg = 'Gagal menghubungkan WebSocket terminal (periksa izin, approval prod, atau status agen).';
		};

		sock.onclose = (ev) => {
			if (ws !== sock) return;
			if (status !== 'error') {
				status = 'closed';
				statusMsg = ev.reason ? `Koneksi selesai (${ev.reason})` : 'Koneksi terminal ditutup';
			}
		};
	}

	onMount(() => {
		if (!containerEl) return;
		const xterm = new XTerm({
			cursorBlink: true,
			fontFamily: 'JetBrains Mono, ui-monospace, SFMono-Regular, Menlo, monospace',
			fontSize: 13,
			theme: {
				background: '#0B1016',
				foreground: '#F8FAFC',
				cursor: '#38BDF8',
				selectionBackground: '#0369A1'
			}
		});
		const fit = new FitAddon();
		xterm.loadAddon(fit);
		xterm.open(containerEl);
		fit.fit();

		xterm.onData((data) => {
			sendFrame('term.data', {
				channel_id: '00000000-0000-0000-0000-000000000000',
				data_b64: bytesToBase64(textEncoder.encode(data))
			});
		});

		term = xterm;
		fitAddon = fit;

		resizeObs = new ResizeObserver(() => {
			sendResize();
		});
		resizeObs.observe(containerEl);

		connect();
	});

	onDestroy(() => {
		resizeObs?.disconnect();
		teardownSocket();
		term?.dispose();
		term = null;
		fitAddon = null;
	});

	function disconnectSession() {
		teardownSocket();
		status = 'closed';
		statusMsg = 'Sesi diputus oleh pengguna';
		onClose?.();
	}
</script>

<div class="space-y-3">
	<div class="flex flex-wrap items-center justify-between gap-2">
		<div class="flex items-center gap-2">
			<span
				class="rounded-full px-2.5 py-0.5 text-xs font-semibold uppercase {status === 'open'
					? 'status-ok'
					: status === 'error'
						? 'status-danger'
						: 'status-warn'}"
			>
				{status}
			</span>
			<span class="text-xs text-muted-foreground">{statusMsg}</span>
		</div>
		<div class="flex items-center gap-2">
			<button type="button" class="clay-button-secondary" onclick={connect}>
				<RotateCcw size={15} />
				<span>Sambung Ulang</span>
			</button>
			<button type="button" class="clay-button-danger" onclick={disconnectSession}>
				<Power size={15} />
				<span>Tutup Sesi</span>
			</button>
		</div>
	</div>

	<div
		bind:this={containerEl}
		class="h-[360px] w-full overflow-hidden rounded-2xl border border-border bg-[#0B1016] p-2 sm:h-[420px]"
		aria-label="Terminal Web PTY"
	></div>
</div>
