/// <reference types="@sveltejs/kit" />
/// <reference no-default-lib="true" />
/// <reference lib="esnext" />
/// <reference lib="webworker" />
import { immutable, assets } from '$app/manifest';
import { version } from '$app/env';

const sw = self as unknown as ServiceWorkerGlobalScope;

const BASE = '/opsku';
const CACHE_PREFIX = 'opsku-pwa-shell-';
const CACHE_NAME = `${CACHE_PREFIX}${version}`;
const OFFLINE_URL = `${BASE}/offline`;

const STATIC_ASSETS = [...immutable, ...assets].map((e) => (e.path.startsWith('/') ? e.path : `/${e.path}`)).filter(
	(asset) => asset.startsWith(`${BASE}/`) && asset !== `${BASE}/service-worker.js`
);
const PRECACHE_URLS = Array.from(new Set([...STATIC_ASSETS, OFFLINE_URL]));
const ASSET_SET = new Set(STATIC_ASSETS);

function isSensitiveOrDynamic(pathname: string): boolean {
	if (pathname === `${BASE}/api` || pathname.startsWith(`${BASE}/api/`)) return true;
	if (pathname === `${BASE}/metrics`) return true;
	if (pathname === `${BASE}/login` || pathname.startsWith(`${BASE}/auth/`)) return true;
	if (pathname === `${BASE}/service-worker.js`) return true;
	if (pathname.includes('__data.json')) return true;
	return false;
}

sw.addEventListener('install', (event) => {
	event.waitUntil(
		(async () => {
			const cache = await caches.open(CACHE_NAME);
			await cache.addAll(PRECACHE_URLS);
		})()
	);
});

sw.addEventListener('activate', (event) => {
	event.waitUntil(
		(async () => {
			const keys = await caches.keys();
			// Strictly prune only OpsKu caches; never remove caches belonging to sibling apps.
			await Promise.all(
				keys
					.filter((key) => key.startsWith(CACHE_PREFIX) && key !== CACHE_NAME)
					.map((key) => caches.delete(key))
			);
			await sw.clients.claim();
		})()
	);
});

sw.addEventListener('message', (event) => {
	if (event.data && event.data.type === 'SKIP_WAITING') {
		void sw.skipWaiting();
	}
});

sw.addEventListener('fetch', (event) => {
	const req = event.request;
	if (req.method !== 'GET') return;

	let url: URL;
	try {
		url = new URL(req.url);
	} catch {
		return;
	}

	if (url.origin !== sw.location.origin) return;
	if (url.pathname !== BASE && !url.pathname.startsWith(`${BASE}/`)) return;
	if (isSensitiveOrDynamic(url.pathname)) return;

	if (ASSET_SET.has(url.pathname)) {
		event.respondWith(
			(async () => {
				const cache = await caches.open(CACHE_NAME);
				const cached = await cache.match(url.pathname);
				if (cached) return cached;
				const response = await fetch(req);
				if (response.ok) {
					await cache.put(url.pathname, response.clone());
				}
				return response;
			})()
		);
		return;
	}

	if (req.mode === 'navigate') {
		event.respondWith(
			(async () => {
				try {
					return await fetch(req);
				} catch {
					const cache = await caches.open(CACHE_NAME);
					const offline = await cache.match(OFFLINE_URL);
					return offline ?? Response.error();
				}
			})()
		);
	}
});
