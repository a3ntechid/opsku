const THEME_KEY = 'opsku_theme';

class ThemeStore {
	isDark = $state(false);

	init(): void {
		if (typeof document === 'undefined') return;
		this.isDark = document.documentElement.classList.contains('dark');
		this.syncMeta(this.isDark);
	}

	syncMeta(dark = this.isDark): void {
		if (typeof document === 'undefined') return;
		const meta = document.querySelector('meta[name="theme-color"]');
		if (meta) {
			meta.setAttribute('content', dark ? '#0F1419' : '#FFFBF4');
		}
	}

	set(dark: boolean): void {
		this.isDark = dark;
		if (typeof document !== 'undefined') {
			document.documentElement.classList.toggle('dark', dark);
			this.syncMeta(dark);
		}
		try {
			localStorage.setItem(THEME_KEY, dark ? 'dark' : 'light');
		} catch {
			// Ignore blocked storage; DOM class remains active for this session.
		}
	}

	toggle(): void {
		this.set(!this.isDark);
	}
}

export const theme = new ThemeStore();
