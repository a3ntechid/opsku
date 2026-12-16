<script lang="ts">
	import { goto } from '$app/navigation';
	import {
		Search,
		Server,
		FolderGit2,
		Database,
		Globe,
		ShieldCheck,
		FileCheck2,
		ClipboardCheck,
		Bell,
		Settings,
		UserCheck,
		LayoutDashboard,
		SunMoon,
		X,
		CornerDownLeft
	} from '@lucide/svelte';
	import {
		api,
		type AlertRuleSummary,
		type EdgeDomainSummary,
		type ManagedDatabaseSummary,
		type NodeSummary,
		type StackSummary
	} from '$lib/api';
	import { theme } from '$lib/theme.svelte';

	interface PaletteEntry {
		id: string;
		label: string;
		subtitle: string;
		category: string;
		href?: string;
		minRole: 'viewer' | 'operator' | 'admin';
		keywords: string;
		run?: () => void | Promise<void>;
	}

	let {
		open = $bindable(false),
		role = 'viewer',
		onClose = (_restoreFocus: boolean) => {}
	}: {
		open?: boolean;
		role?: string;
		onClose?: (restoreFocus: boolean) => void;
	} = $props();

	let query = $state('');
	let selectedIndex = $state(0);
	let loadingResources = $state(false);
	let resourceEntries = $state<PaletteEntry[]>([]);
	let inputEl: HTMLInputElement | undefined = $state();

	function roleRank(r: string): number {
		if (r === 'admin') return 3;
		if (r === 'operator') return 2;
		return 1;
	}

	const STATIC_ENTRIES: PaletteEntry[] = [
		{
			id: 'nav-dashboard',
			label: 'Dashboard Armada',
			subtitle: 'Ringkasan node, triase insiden, dan operasi terbaru',
			category: 'Navigasi',
			href: '/opsku/dashboard',
			minRole: 'viewer',
			keywords: 'dashboard home armada ringkasan overview'
		},
		{
			id: 'nav-servers',
			label: 'Servers',
			subtitle: 'Inventaris node, telemetri, Docker, systemd, terminal',
			category: 'Navigasi',
			href: '/opsku/servers',
			minRole: 'viewer',
			keywords: 'servers nodes compute host'
		},
		{
			id: 'nav-projects',
			label: 'Projects & Stacks',
			subtitle: 'Proyek, environment dev/staging/prod, dan deployment',
			category: 'Navigasi',
			href: '/opsku/projects',
			minRole: 'viewer',
			keywords: 'projects stacks deploy compose paas'
		},
		{
			id: 'nav-databases',
			label: 'Managed Databases',
			subtitle: 'Postgres, MySQL, Redis, jadwal backup, dan restore',
			category: 'Navigasi',
			href: '/opsku/databases',
			minRole: 'viewer',
			keywords: 'databases postgres mysql redis backup restore'
		},
		{
			id: 'nav-domains',
			label: 'Edge Domains',
			subtitle: 'Routing hostname Caddy & Cloudflare Tunnel',
			category: 'Navigasi',
			href: '/opsku/domains',
			minRole: 'viewer',
			keywords: 'domains edge caddy cloudflare tunnel routing'
		},
		{
			id: 'nav-firewall',
			label: 'TTL Firewall',
			subtitle: 'Whitelist IPv4/CIDR sementara dan status nftables',
			category: 'Navigasi',
			href: '/opsku/firewall',
			minRole: 'viewer',
			keywords: 'firewall ttl nftables whitelist port keamanan'
		},
		{
			id: 'nav-lint',
			label: 'Compose Security Linter',
			subtitle: 'Audit keamanan YAML docker-compose sebelum deploy',
			category: 'Navigasi',
			href: '/opsku/lint',
			minRole: 'viewer',
			keywords: 'lint security compose yaml linter'
		},
		{
			id: 'nav-audit',
			label: 'Audit & Persetujuan',
			subtitle: 'Kotak persetujuan produksi, operasi, dan jejak audit',
			category: 'Navigasi',
			href: '/opsku/audit',
			minRole: 'viewer',
			keywords: 'audit logs operations persetujuan approval'
		},
		{
			id: 'nav-akun',
			label: 'Akun & Keamanan',
			subtitle: 'TOTP 2FA, kunci API pribadi, dan status PWA',
			category: 'Navigasi',
			href: '/opsku/akun',
			minRole: 'viewer',
			keywords: 'akun profil 2fa totp api key pwa'
		},
		{
			id: 'nav-alerts',
			label: 'Alerts & Notifikasi',
			subtitle: 'Aturan alert per node, test notifikasi, dan outbox',
			category: 'Navigasi',
			href: '/opsku/alerts',
			minRole: 'admin',
			keywords: 'alerts notifikasi webhook telegram outbox aturan'
		},
		{
			id: 'nav-settings',
			label: 'Pengaturan Pengguna',
			subtitle: 'Kelola user, peran, undangan, dan kebijakan shell',
			category: 'Navigasi',
			href: '/opsku/settings',
			minRole: 'admin',
			keywords: 'settings users pengaturan peran admin invite'
		},
		{
			id: 'act-theme',
			label: 'Ganti Tema Terang / Gelap',
			subtitle: 'Beralih antara Warm Ivory Clay dan Deep Slate Clay',
			category: 'Aksi Cepat',
			minRole: 'viewer',
			keywords: 'theme dark light tema gelap terang warm ivory',
			run: () => theme.toggle()
		},
		{
			id: 'act-deploy',
			label: 'Kelola Proyek & Deployment',
			subtitle: 'Buka proyek dan jalankan deployment terverifikasi',
			category: 'Aksi Cepat',
			href: '/opsku/projects',
			minRole: 'operator',
			keywords: 'deploy stack create project action'
		},
		{
			id: 'act-firewall',
			label: 'Kelola Lease Firewall TTL',
			subtitle: 'Tambah atau cabut akses sementara port TCP',
			category: 'Aksi Cepat',
			href: '/opsku/firewall',
			minRole: 'admin',
			keywords: 'firewall allow ip lease revoke admin'
		},
		{
			id: 'act-alerts',
			label: 'Buat Aturan Alert',
			subtitle: 'Konfigurasi webhook HTTPS atau Telegram per node',
			category: 'Aksi Cepat',
			href: '/opsku/alerts',
			minRole: 'admin',
			keywords: 'buat aturan alert webhook telegram admin'
		}
	];

	function portal(node: HTMLElement) {
		document.body.appendChild(node);
		return {
			destroy() {
				node.remove();
			}
		};
	}

	async function loadResources() {
		loadingResources = true;
		try {
			const isAdminUser = roleRank(role) >= 3;
			const reqs: Promise<void>[] = [
				api<{ nodes: NodeSummary[] }>('/nodes').then((res) => {
					for (const n of res.nodes ?? []) {
						resourceEntries.push({
							id: `node-${n.id}`,
							label: n.name,
							subtitle: `Server · ${n.env} · ${n.status}`,
							category: 'Servers',
							href: `/opsku/servers/${encodeURIComponent(n.id)}`,
							minRole: 'viewer',
							keywords: `server node ${n.name} ${n.env} ${n.status}`
						});
					}
				}),
				api<{ stacks: StackSummary[] }>('/stacks').then((res) => {
					for (const s of res.stacks ?? []) {
						resourceEntries.push({
							id: `stack-${s.id}`,
							label: s.name,
							subtitle: `Stack · ${s.env} · ${s.status}`,
							category: 'Stacks',
							href: `/opsku/stacks/${encodeURIComponent(s.id)}`,
							minRole: 'viewer',
							keywords: `stack ${s.name} ${s.env} ${s.source_type}`
						});
					}
				}),
				api<{ databases: ManagedDatabaseSummary[] }>('/databases').then((res) => {
					for (const d of res.databases ?? []) {
						resourceEntries.push({
							id: `db-${d.id}`,
							label: d.name,
							subtitle: `Database · ${d.engine} · ${d.node_name}`,
							category: 'Databases',
							href: '/opsku/databases',
							minRole: 'viewer',
							keywords: `database ${d.name} ${d.engine} ${d.node_name}`
						});
					}
				}),
				api<{ domains: EdgeDomainSummary[] }>('/domains').then((res) => {
					for (const dom of res.domains ?? []) {
						resourceEntries.push({
							id: `dom-${dom.id}`,
							label: dom.hostname,
							subtitle: `Domain · ${dom.provider} · ${dom.stack_name}`,
							category: 'Domains',
							href: '/opsku/domains',
							minRole: 'viewer',
							keywords: `domain ${dom.hostname} ${dom.provider} ${dom.stack_name}`
						});
					}
				})
			];

			if (isAdminUser) {
				reqs.push(
					api<{ rules: AlertRuleSummary[] }>('/alerts/rules').then((res) => {
						for (const r of res.rules ?? []) {
							resourceEntries.push({
								id: `alert-${r.id}`,
								label: r.name,
								subtitle: `Alert · ${r.kind} · ${r.channel}`,
								category: 'Alerts',
								href: '/opsku/alerts',
								minRole: 'admin',
								keywords: `alert rule ${r.name} ${r.kind} ${r.channel}`
							});
						}
					})
				);
			}

			resourceEntries = [];
			await Promise.allSettled(reqs);
		} finally {
			loadingResources = false;
		}
	}

	$effect(() => {
		if (open) {
			query = '';
			selectedIndex = 0;
			void loadResources();
			queueMicrotask(() => inputEl?.focus());
		}
	});

	let myRank = $derived(roleRank(role));

	let filteredItems = $derived.by(() => {
		const q = query.trim().toLowerCase();
		const combined = [...STATIC_ENTRIES, ...resourceEntries].filter(
			(item) => myRank >= roleRank(item.minRole)
		);
		if (!q) return combined.slice(0, 12);
		return combined
			.filter(
				(item) =>
					item.label.toLowerCase().includes(q) ||
					item.subtitle.toLowerCase().includes(q) ||
					item.category.toLowerCase().includes(q) ||
					item.keywords.toLowerCase().includes(q)
			)
			.slice(0, 16);
	});

	$effect(() => {
		if (selectedIndex >= filteredItems.length) {
			selectedIndex = Math.max(0, filteredItems.length - 1);
		}
	});

	function closeAndNotify(restoreFocus: boolean) {
		open = false;
		onClose(restoreFocus);
	}

	async function executeItem(item: PaletteEntry) {
		closeAndNotify(!item.href);
		if (item.run) {
			await item.run();
			return;
		}
		if (item.href) {
			await goto(item.href);
		}
	}

	function onKeydown(e: KeyboardEvent) {
		if (!open) return;
		if (e.key === 'Escape') {
			e.preventDefault();
			e.stopPropagation();
			closeAndNotify(true);
			return;
		}
		if (e.key === 'ArrowDown') {
			e.preventDefault();
			if (filteredItems.length > 0) {
				selectedIndex = (selectedIndex + 1) % filteredItems.length;
			}
			return;
		}
		if (e.key === 'ArrowUp') {
			e.preventDefault();
			if (filteredItems.length > 0) {
				selectedIndex = (selectedIndex - 1 + filteredItems.length) % filteredItems.length;
			}
			return;
		}
		if (e.key === 'Enter' && filteredItems.length > 0) {
			e.preventDefault();
			const target = filteredItems[selectedIndex] ?? filteredItems[0];
			if (target) void executeItem(target);
		}
	}

	function iconForCategory(category: string, href?: string) {
		if (category === 'Aksi Cepat' && !href) return SunMoon;
		if (href?.startsWith('/opsku/servers') || category === 'Servers') return Server;
		if (href?.startsWith('/opsku/projects') || href?.startsWith('/opsku/stacks') || category === 'Stacks') {
			return FolderGit2;
		}
		if (href?.startsWith('/opsku/databases') || category === 'Databases') return Database;
		if (href?.startsWith('/opsku/domains') || category === 'Domains') return Globe;
		if (href?.startsWith('/opsku/firewall')) return ShieldCheck;
		if (href?.startsWith('/opsku/lint')) return FileCheck2;
		if (href?.startsWith('/opsku/audit')) return ClipboardCheck;
		if (href?.startsWith('/opsku/alerts') || category === 'Alerts') return Bell;
		if (href?.startsWith('/opsku/settings')) return Settings;
		if (href?.startsWith('/opsku/akun')) return UserCheck;
		return LayoutDashboard;
	}
</script>

{#if open}
	<div
		use:portal
		class="fixed inset-0 z-50 flex items-start justify-center bg-black/50 px-4 pt-16 pb-6 backdrop-blur-sm sm:pt-24"
		role="dialog"
		aria-modal="true"
		aria-label="Command Palette OpsKu"
		tabindex="-1"
		onkeydown={onKeydown}
		onclick={(e) => {
			if (e.target === e.currentTarget) closeAndNotify(true);
		}}
	>
		<div class="clay-card w-full max-w-xl overflow-hidden">
			<div class="flex items-center gap-2 border-b border-border px-4 py-3">
				<Search size={18} class="shrink-0 text-primary" />
				<input
					bind:this={inputEl}
					type="text"
					data-testid="cmdk-input"
					class="min-h-[44px] w-full bg-transparent text-sm text-foreground outline-none placeholder:text-muted-foreground"
					bind:value={query}
					placeholder="Cari halaman, server, stack, domain, atau aksi..."
					aria-label="Kata kunci pencarian command palette"
				/>
				<button
					type="button"
					class="clay-button-secondary !min-h-[44px] !min-w-[44px] !p-0"
					aria-label="Tutup command palette"
					onclick={() => closeAndNotify(true)}
				>
					<X size={16} />
				</button>
			</div>

			<div data-testid="cmdk-results" class="max-h-[60vh] overflow-y-auto p-2">
				{#if filteredItems.length === 0}
					<div class="p-6 text-center text-sm text-muted-foreground">
						{loadingResources ? 'Memuat sumber daya armada...' : 'Tidak ada perintah atau sumber daya yang cocok.'}
					</div>
				{:else}
					<ul role="listbox" aria-label="Hasil command palette" class="space-y-1">
						{#each filteredItems as item, idx (item.id)}
							{@const Icon = iconForCategory(item.category, item.href)}
							{@const selected = idx === selectedIndex}
							<li>
								<button
									type="button"
									role="option"
									aria-selected={selected}
									data-href={item.href ?? ''}
									onclick={() => executeItem(item)}
									onmouseenter={() => (selectedIndex = idx)}
									class="flex min-h-[44px] w-full items-center justify-between gap-3 rounded-2xl px-3.5 py-2.5 text-left transition {selected
										? 'bg-elevated text-foreground ring-2 ring-primary'
										: 'text-foreground hover:bg-elevated'}"
								>
									<div class="flex min-w-0 items-center gap-3">
										<span class="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-card text-primary border border-border">
											<Icon size={16} />
										</span>
										<div class="min-w-0">
											<div class="truncate text-sm font-semibold text-foreground">{item.label}</div>
											<div class="truncate text-xs text-muted-foreground">{item.subtitle}</div>
										</div>
									</div>
									<div class="flex shrink-0 items-center gap-2">
										<span class="rounded-full bg-card px-2 py-0.5 text-[11px] font-semibold text-muted-foreground border border-border">
											{item.category}
										</span>
										{#if selected}
											<CornerDownLeft size={14} class="text-primary" />
										{/if}
									</div>
								</button>
							</li>
						{/each}
					</ul>
				{/if}
			</div>

			<div class="flex flex-wrap items-center justify-between gap-2 border-t border-border bg-elevated px-4 py-2 text-xs text-muted-foreground">
				<span>Navigasi: Panah Atas/Bawah · Buka: Enter · Tutup: Esc</span>
				<span class="font-mono uppercase">{role}</span>
			</div>
		</div>
	</div>
{/if}
