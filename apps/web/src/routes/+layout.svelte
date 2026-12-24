<script lang="ts">
	import '../app.css';
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import {
		LayoutDashboard,
		Server,
		FileCheck2,
		ClipboardCheck,
		Settings,
		UserCheck,
		LogOut,
		Sun,
		Moon,
		Menu,
		X,
		FolderGit2,
		Database,
		Globe,
		ShieldCheck,
		Bell,
		Search
	} from '@lucide/svelte';
	import { api, setCsrfToken } from '#lib/api';
	import { theme } from '#lib/theme.svelte';
	import { pwa } from '#lib/pwa.svelte';
	import OpsKuMark from '#lib/components/OpsKuMark.svelte';
	import PwaStatusBanner from '#lib/PwaStatusBanner.svelte';
	import CommandPalette from '#lib/CommandPalette.svelte';

	let { data, children } = $props();
	let drawerOpen = $state(false);
	let loggingOut = $state(false);
	let cmdkOpen = $state(false);
	let cmdkReturnFocusEl: HTMLElement | null = null;

	let pathname: string = $derived(page.url.pathname);
	let isAuthRoute = $derived(
		pathname === '/opsku/login' || pathname === '/opsku/offline'
	);
	let isAdmin = $derived(data.user?.role === 'admin');
	let userRole = $derived(data.user?.role ?? 'viewer');

	let navGroups = $derived(
		[
			{
				group: 'Overview',
				items: [
					{ href: '/opsku/dashboard', label: 'Dashboard', icon: LayoutDashboard, show: true }
				]
			},
			{
				group: 'Compute',
				items: [{ href: '/opsku/servers', label: 'Servers', icon: Server, show: true }]
			},
			{
				group: 'PaaS',
				items: [
					{ href: '/opsku/projects', label: 'Projects & Stacks', icon: FolderGit2, show: true },
					{ href: '/opsku/databases', label: 'Databases', icon: Database, show: true },
					{ href: '/opsku/domains', label: 'Edge Domains', icon: Globe, show: true }
				]
			},
			{
				group: 'Security',
				items: [
					{ href: '/opsku/lint', label: 'Compose Linter', icon: FileCheck2, show: true },
					{ href: '/opsku/firewall', label: 'TTL Firewall', icon: ShieldCheck, show: true },
					{ href: '/opsku/audit', label: 'Audit Logs', icon: ClipboardCheck, show: true }
				]
			},
			{
				group: 'System',
				items: [
					{ href: '/opsku/alerts', label: 'Alerts', icon: Bell, show: isAdmin },
					{ href: '/opsku/settings', label: 'Pengaturan', icon: Settings, show: isAdmin },
					{ href: '/opsku/akun', label: 'Akun', icon: UserCheck, show: true }
				]
			}
		]
			.map((g) => ({ ...g, items: g.items.filter((i) => i.show) }))
			.filter((g) => g.items.length > 0)
	);

	let bottomNavItems = $derived([
		{ href: '/opsku/dashboard', label: 'Dashboard', icon: LayoutDashboard },
		{ href: '/opsku/servers', label: 'Servers', icon: Server },
		{ href: '/opsku/projects', label: 'Stacks', icon: FolderGit2 },
		{ href: '/opsku/firewall', label: 'Firewall', icon: ShieldCheck },
		{ href: '/opsku/akun', label: 'Akun', icon: UserCheck }
	]);

	$effect(() => {
		setCsrfToken(data.csrf ?? null);
	});

	onMount(() => {
		theme.init();
		const stopPwa = pwa.init();
		const onPreloadError = () => {
			try {
				if (!sessionStorage.getItem('opsku_preload_reloaded')) {
					sessionStorage.setItem('opsku_preload_reloaded', '1');
					window.location.reload();
				}
			} catch {
				window.location.reload();
			}
		};
		window.addEventListener('vite:preloadError', onPreloadError);
		const onPageShow = (e: PageTransitionEvent) => {
			if (e.persisted && !isAuthRoute) {
				window.location.reload();
			}
		};
		window.addEventListener('pageshow', onPageShow);
		return () => {
			stopPwa();
			window.removeEventListener('vite:preloadError', onPreloadError);
			window.removeEventListener('pageshow', onPageShow);
		};
	});

	function openCommandPalette() {
		cmdkReturnFocusEl = document.activeElement instanceof HTMLElement ? document.activeElement : null;
		cmdkOpen = true;
	}

	function closeCommandPalette(restoreFocus: boolean) {
		cmdkOpen = false;
		if (restoreFocus && cmdkReturnFocusEl) {
			const target = cmdkReturnFocusEl;
			cmdkReturnFocusEl = null;
			queueMicrotask(() => target.focus());
		} else {
			cmdkReturnFocusEl = null;
		}
	}

	function onWindowKeydown(e: KeyboardEvent) {
		if (!isAuthRoute && data.user && (e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
			e.preventDefault();
			if (cmdkOpen) {
				closeCommandPalette(true);
			} else {
				openCommandPalette();
			}
		}
	}

	async function handleLogout() {
		if (loggingOut) return;
		loggingOut = true;
		try {
			await api('/auth/logout', { method: 'POST' });
		} catch {
			// Clear local view state even if session was already revoked server-side.
		} finally {
			setCsrfToken(null);
			loggingOut = false;
			drawerOpen = false;
			window.location.assign('/opsku/login');
		}
	}
</script>

<svelte:window onkeydown={onWindowKeydown} />

{#if isAuthRoute || !data.user}
	<div class="min-h-dvh bg-background text-foreground">
		{@render children()}
	</div>
{:else}
	<div class="min-h-dvh bg-background text-foreground lg:grid lg:grid-cols-[264px_minmax(0,1fr)]">
		<!-- Desktop Sidebar -->
		<aside
			class="hidden border-r border-border bg-card p-5 lg:sticky lg:top-0 lg:flex lg:h-dvh lg:flex-col lg:justify-between lg:overflow-y-auto"
		>
			<div class="space-y-5">
				<a href="/opsku/dashboard" class="clay-brand-pill flex items-center gap-3 px-3.5 py-2.5">
					<OpsKuMark size={20} />
					<div class="leading-tight">
						<div class="font-display text-base font-bold text-foreground">OpsKu</div>
						<div class="text-xs font-medium text-muted-foreground">Control Plane</div>
					</div>
				</a>

				<nav aria-label="Navigasi utama" class="space-y-4">
					{#each navGroups as group (group.group)}
						<div class="space-y-1">
							<div class="px-2 pb-0.5 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
								{group.group}
							</div>
							{#each group.items as item (item.href)}
								{@const active = pathname === item.href || pathname.startsWith(`${item.href}/`)}
								{@const Icon = item.icon}
								<a
									href={item.href}
									class="flex min-h-[44px] items-center gap-3 rounded-2xl px-3.5 py-2 text-sm font-semibold transition {active
										? 'bg-elevated text-primary ring-2 ring-primary'
										: 'text-foreground hover:bg-elevated'}"
								>
									<Icon size={18} />
									<span>{item.label}</span>
								</a>
							{/each}
						</div>
					{/each}
				</nav>
			</div>

			<div class="space-y-3 border-t border-border pt-4">
				<div class="clay-card-elevated px-3.5 py-2.5">
					<div class="truncate text-sm font-semibold text-foreground">{data.user.name}</div>
					<div class="truncate text-xs text-muted-foreground">{data.user.email}</div>
					<div class="mt-1 inline-flex rounded-full bg-card px-2 py-0.5 text-xs font-semibold uppercase text-primary">
						{data.user.role}
					</div>
				</div>
				<button
					type="button"
					class="clay-button-secondary w-full"
					onclick={handleLogout}
					disabled={loggingOut}
				>
					<LogOut size={16} />
					<span>{loggingOut ? 'Keluar...' : 'Keluar'}</span>
				</button>
			</div>
		</aside>

		<!-- Main Column -->
		<div class="flex min-h-dvh min-w-0 flex-col pb-[calc(5.5rem+env(safe-area-inset-bottom))] lg:pb-0">
			<header
				class="sticky top-0 z-30 flex items-center justify-between gap-3 border-b border-border bg-card/95 px-4 py-3 md:backdrop-blur-md lg:px-8"
			>
				<div class="flex min-w-0 items-center gap-2.5">
					<button
						type="button"
						class="clay-button-secondary !min-h-[44px] !min-w-[44px] !p-0 lg:hidden"
						aria-label={drawerOpen ? 'Tutup menu' : 'Buka menu'}
						onclick={() => (drawerOpen = !drawerOpen)}
					>
						{#if drawerOpen}
							<X size={18} />
						{:else}
							<Menu size={18} />
						{/if}
					</button>
					<a href="/opsku/dashboard" class="flex items-center gap-2 lg:hidden">
						<span class="clay-brand-pill inline-flex h-9 w-9 items-center justify-center">
							<OpsKuMark size={18} />
						</span>
						<span class="font-display text-base font-bold text-foreground">OpsKu</span>
					</a>
					<div class="hidden items-center gap-2 text-sm text-muted-foreground lg:flex">
						<span class="font-semibold text-foreground">{data.user.name}</span>
						<span>·</span>
						<span class="uppercase">{data.user.role}</span>
					</div>
				</div>

				<div class="flex items-center gap-2">
					<button
						type="button"
						data-testid="cmdk-trigger"
						class="clay-button-secondary !min-h-[44px] px-3 text-sm"
						aria-label="Buka pencarian cepat (Ctrl+K)"
						onclick={openCommandPalette}
					>
						<Search size={16} />
						<span class="hidden sm:inline">Cari</span>
						<kbd class="hidden rounded-md border border-border bg-card px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground md:inline">
							Cmd+K
						</kbd>
					</button>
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
					<button
						type="button"
						class="clay-button-secondary hidden sm:inline-flex"
						onclick={handleLogout}
						disabled={loggingOut}
					>
						<LogOut size={16} />
						<span>Keluar</span>
					</button>
				</div>
			</header>

			<PwaStatusBanner />

			{#if drawerOpen}
				<div class="border-b border-border bg-card px-4 py-3 lg:hidden">
					<nav aria-label="Navigasi seluler" class="space-y-3">
						{#each navGroups as group (group.group)}
							<div class="space-y-1">
								<div class="px-2 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
									{group.group}
								</div>
								{#each group.items as item (item.href)}
									{@const active = pathname === item.href || pathname.startsWith(`${item.href}/`)}
									{@const Icon = item.icon}
									<a
										href={item.href}
										onclick={() => (drawerOpen = false)}
										class="flex min-h-[44px] items-center gap-3 rounded-2xl px-3.5 py-2 text-sm font-semibold {active
											? 'bg-elevated text-primary ring-2 ring-primary'
											: 'text-foreground'}"
									>
										<Icon size={18} />
										<span>{item.label}</span>
									</a>
								{/each}
							</div>
						{/each}
						<button
							type="button"
							class="clay-button-secondary w-full"
							onclick={handleLogout}
							disabled={loggingOut}
						>
							<LogOut size={16} />
							<span>Keluar</span>
						</button>
					</nav>
				</div>
			{/if}

			<main class="mx-auto w-full max-w-6xl flex-1 px-4 py-6 lg:px-8 lg:py-8">
				{@render children()}
			</main>
		</div>

		<!-- Mobile Bottom Navigation -->
		<nav
			aria-label="Navigasi bawah"
			class="clay-bottom-nav fixed inset-x-0 bottom-0 z-30 flex items-center justify-around gap-1 px-2 pt-2 lg:hidden"
		>
			{#each bottomNavItems as item (item.href)}
				{@const active = pathname === item.href || pathname.startsWith(`${item.href}/`)}
				{@const Icon = item.icon}
				<a
					href={item.href}
					class="flex min-h-[44px] min-w-0 flex-1 flex-col items-center justify-center gap-0.5 rounded-2xl px-1.5 py-1 text-[11px] font-semibold {active
						? 'bg-elevated text-primary ring-2 ring-primary'
						: 'text-muted-foreground'}"
				>
					<Icon size={18} />
					<span class="truncate">{item.label}</span>
				</a>
			{/each}
		</nav>
	</div>

	<CommandPalette bind:open={cmdkOpen} role={userRole} onClose={closeCommandPalette} />
{/if}
