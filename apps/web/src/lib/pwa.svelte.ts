import { browser } from '$app/environment';

interface BeforeInstallPromptEvent extends Event {
	prompt: () => Promise<void>;
	userChoice: Promise<{ outcome: 'accepted' | 'dismissed' }>;
}

const SW_URL = '/opsku/service-worker.js';
const SW_SCOPE = '/opsku/';

let supported = $state(false);
let registered = $state(false);
let scope = $state<string | null>(null);
let offline = $state(false);
let installPromptReady = $state(false);
let installed = $state(false);
let updateAvailable = $state(false);
let updating = $state(false);
let installDismissed = $state(false);
let updateDismissed = $state(false);

let deferredPrompt: BeforeInstallPromptEvent | null = null;
let waitingWorker: ServiceWorker | null = null;
let initialized = false;
let userConfirmedReload = false;

function watchInstalling(worker: ServiceWorker | null) {
	if (!worker) return;
	worker.addEventListener('statechange', () => {
		if (worker.state === 'installed' && navigator.serviceWorker.controller) {
			waitingWorker = worker;
			updateAvailable = true;
			updateDismissed = false;
		}
	});
}

export const pwa = {
	get supported() {
		return supported;
	},
	get registered() {
		return registered;
	},
	get scope() {
		return scope;
	},
	get offline() {
		return offline;
	},
	get installPromptReady() {
		return installPromptReady;
	},
	get installed() {
		return installed;
	},
	get updateAvailable() {
		return updateAvailable;
	},
	get updating() {
		return updating;
	},
	get installDismissed() {
		return installDismissed;
	},
	get updateDismissed() {
		return updateDismissed;
	},

	init(): () => void {
		if (!browser || initialized) return () => {};
		initialized = true;

		offline = !navigator.onLine;
		installed =
			window.matchMedia('(display-mode: standalone)').matches ||
			Boolean((navigator as { standalone?: boolean }).standalone);
		supported = 'serviceWorker' in navigator;

		const onOnline = () => {
			offline = false;
		};
		const onOffline = () => {
			offline = true;
		};
		const onBeforeInstall = (e: Event) => {
			e.preventDefault();
			deferredPrompt = e as BeforeInstallPromptEvent;
			installPromptReady = true;
			installDismissed = false;
		};
		const onInstalled = () => {
			deferredPrompt = null;
			installPromptReady = false;
			installed = true;
		};

		window.addEventListener('online', onOnline);
		window.addEventListener('offline', onOffline);
		window.addEventListener('beforeinstallprompt', onBeforeInstall);
		window.addEventListener('appinstalled', onInstalled);

		if (supported) {
			const onControllerChange = () => {
				if (userConfirmedReload) {
					window.location.reload();
				}
			};
			navigator.serviceWorker.addEventListener('controllerchange', onControllerChange);

			void navigator.serviceWorker
				.register(SW_URL, { scope: SW_SCOPE, updateViaCache: 'none' })
				.then((reg) => {
					registered = true;
					scope = reg.scope;
					if (reg.waiting && navigator.serviceWorker.controller) {
						waitingWorker = reg.waiting;
						updateAvailable = true;
					}
					if (reg.installing) {
						watchInstalling(reg.installing);
					}
					reg.addEventListener('updatefound', () => {
						watchInstalling(reg.installing);
					});
				})
				.catch(() => {
					registered = false;
				});
		}

		return () => {
			window.removeEventListener('online', onOnline);
			window.removeEventListener('offline', onOffline);
			window.removeEventListener('beforeinstallprompt', onBeforeInstall);
			window.removeEventListener('appinstalled', onInstalled);
		};
	},

	async promptInstall(): Promise<'accepted' | 'dismissed' | 'unavailable'> {
		if (!deferredPrompt) return 'unavailable';
		await deferredPrompt.prompt();
		const { outcome } = await deferredPrompt.userChoice;
		deferredPrompt = null;
		installPromptReady = false;
		if (outcome === 'accepted') installed = true;
		return outcome;
	},

	applyUpdate(): void {
		if (!waitingWorker) return;
		userConfirmedReload = true;
		updating = true;
		waitingWorker.postMessage({ type: 'SKIP_WAITING' });
	},

	dismissInstall(): void {
		installDismissed = true;
	},

	dismissUpdate(): void {
		updateDismissed = true;
	}
};
