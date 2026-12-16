import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_DIR = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(WEB_DIR, '../..');

function pickFreePort() {
	return new Promise((resolve, reject) => {
		const srv = net.createServer();
		srv.unref();
		srv.on('error', reject);
		srv.listen(0, '127.0.0.1', () => {
			const addr = srv.address();
			srv.close(() => resolve(addr.port));
		});
	});
}

async function waitTcp(port, host = '127.0.0.1', timeoutMs = 15000) {
	const deadline = Date.now() + timeoutMs;
	while (Date.now() < deadline) {
		const ok = await new Promise((resolve) => {
			const s = net.connect(port, host);
			s.once('connect', () => {
				s.destroy();
				resolve(true);
			});
			s.once('error', () => resolve(false));
		});
		if (ok) return;
		await new Promise((r) => setTimeout(r, 100));
	}
	throw new Error(`Timed out waiting for ${host}:${port}`);
}

function findCoreBinary() {
	const targetDir = process.env.CARGO_TARGET_DIR || path.join(REPO_ROOT, 'target');
	const candidates = [
		process.env.OPSKU_CORE_BIN,
		path.join(targetDir, 'debug', 'opsku-core'),
		path.join(REPO_ROOT, 'target', 'debug', 'opsku-core')
	].filter(Boolean);
	for (const p of candidates) {
		if (fs.existsSync(p)) return p;
	}
	throw new Error(
		`opsku-core binary not found (${candidates.join(', ')}). Run cargo build --locked -p opsku-core first.`
	);
}

function findBrowserExecutable() {
	const candidates = [
		process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH,
		'/Applications/Brave Browser.app/Contents/MacOS/Brave Browser',
		'/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
		'/Applications/Chromium.app/Contents/MacOS/Chromium',
		'/usr/bin/chromium',
		'/usr/bin/chromium-browser',
		'/usr/bin/google-chrome'
	].filter(Boolean);
	for (const p of candidates) {
		if (fs.existsSync(p)) return p;
	}
	return chromium.executablePath();
}

function base32Decode(input) {
	const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
	const clean = input.toUpperCase().replace(/[^A-Z2-7]/g, '');
	let bits = 0;
	let value = 0;
	const out = [];
	for (const ch of clean) {
		value = (value << 5) | alphabet.indexOf(ch);
		bits += 5;
		if (bits >= 8) {
			out.push((value >>> (bits - 8)) & 0xff);
			bits -= 8;
		}
	}
	return Buffer.from(out);
}

function generateTotp(secretB32, unixSec = Math.floor(Date.now() / 1000)) {
	const key = base32Decode(secretB32);
	const counter = Math.floor(unixSec / 30);
	const msg = Buffer.alloc(8);
	msg.writeBigUInt64BE(BigInt(counter));
	const hmac = crypto.createHmac('sha1', key).update(msg).digest();
	const offset = hmac[hmac.length - 1] & 0x0f;
	const code =
		((hmac[offset] & 0x7f) << 24) |
		((hmac[offset + 1] & 0xff) << 16) |
		((hmac[offset + 2] & 0xff) << 8) |
		(hmac[offset + 3] & 0xff);
	return String(code % 1_000_000).padStart(6, '0');
}

async function waitStableTotpSec() {
	const mod = Math.floor(Date.now() / 1000) % 30;
	if (mod >= 15) {
		await new Promise((r) => setTimeout(r, (32 - mod) * 1000));
	} else if (mod < 2) {
		await new Promise((r) => setTimeout(r, (2 - mod) * 1000));
	}
	return Math.floor(Date.now() / 1000);
}

function parseColor(cssColor) {
	const m = String(cssColor || '').match(/rgba?\(\s*([\d.]+)[,\s]+([\d.]+)[,\s]+([\d.]+)(?:[,\s/]+([\d.]+))?\s*\)/i);
	if (!m) return null;
	return {
		r: Number(m[1]),
		g: Number(m[2]),
		b: Number(m[3]),
		a: m[4] === undefined ? 1 : Number(m[4])
	};
}

function relLuminance({ r, g, b }) {
	const f = (v) => {
		const s = v / 255;
		return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
	};
	return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
}

function contrastRatio(fg, bg) {
	const l1 = relLuminance(fg);
	const l2 = relLuminance(bg);
	const [hi, lo] = l1 >= l2 ? [l1, l2] : [l2, l1];
	return (hi + 0.05) / (lo + 0.05);
}

async function auditLayoutAndContrast(page, label) {
	const res = await page.evaluate(() => {
		const overflowPx = Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth);

		const isTransparent = (str) => {
			if (!str || str === 'transparent' || str === 'rgba(0, 0, 0, 0)') return true;
			const m = str.match(/rgba\([^,]+,[^,]+,[^,]+,\s*([\d.]+)\)/);
			return m ? Number(m[1]) < 0.05 : false;
		};

		const resolveBgs = (el) => {
			let cur = el;
			while (cur) {
				const st = getComputedStyle(cur);
				if (st.backgroundImage && st.backgroundImage.includes('gradient(')) {
					const stops = st.backgroundImage.match(/rgba?\([^)]+\)/g);
					if (stops && stops.length > 0) return stops;
				}
				if (!isTransparent(st.backgroundColor)) {
					return [st.backgroundColor];
				}
				cur = cur.parentElement;
			}
			return [getComputedStyle(document.body).backgroundColor || getComputedStyle(document.documentElement).backgroundColor];
		};

		const textSamples = [];
		for (const el of document.querySelectorAll('h1, h2, p, a, button, span, dt, dd, label')) {
			const rect = el.getBoundingClientRect();
			if (rect.width < 4 || rect.height < 4) continue;
			const st = getComputedStyle(el);
			if (st.visibility === 'hidden' || st.display === 'none') continue;
			const directText = Array.from(el.childNodes)
				.filter((n) => n.nodeType === 3)
				.map((n) => n.textContent.trim())
				.join('');
			if (!directText) continue;
			textSamples.push({
				tag: el.tagName.toLowerCase(),
				text: directText.slice(0, 40),
				fg: st.color,
				bgs: resolveBgs(el),
				fontSize: parseFloat(st.fontSize) || 14,
				fontWeight: parseInt(st.fontWeight, 10) || 400
			});
		}

		const controlBorders = [];
		for (const el of document.querySelectorAll('input, button.clay-button-secondary')) {
			const rect = el.getBoundingClientRect();
			if (rect.width < 10 || rect.height < 10) continue;
			const st = getComputedStyle(el);
			if (st.visibility === 'hidden' || st.display === 'none') continue;
			controlBorders.push({
				tag: el.tagName.toLowerCase(),
				border: st.borderTopColor,
				bgs: resolveBgs(el.parentElement || document.body)
			});
		}

		return { overflowPx, textSamples, controlBorders };
	});

	let minTextRatio = 99;
	let worstText = null;
	for (const s of res.textSamples) {
		const fg = parseColor(s.fg);
		if (!fg || fg.a < 0.9) continue;
		for (const rawBg of s.bgs) {
			const bg = parseColor(rawBg);
			if (!bg || bg.a < 0.9) continue;
			const r = contrastRatio(fg, bg);
			if (r < minTextRatio) {
				minTextRatio = r;
				worstText = { ...s, bg: rawBg, ratio: r };
			}
		}
	}

	let minControlBorderRatio = 99;
	let worstControl = null;
	for (const c of res.controlBorders) {
		const bd = parseColor(c.border);
		if (!bd || bd.a < 0.9) continue;
		for (const rawBg of c.bgs) {
			const bg = parseColor(rawBg);
			if (!bg || bg.a < 0.9) continue;
			const r = contrastRatio(bd, bg);
			if (r < minControlBorderRatio) {
				minControlBorderRatio = r;
				worstControl = { ...c, bg: rawBg, ratio: r };
			}
		}
	}

	return {
		label,
		overflowPx: res.overflowPx,
		minTextRatio,
		worstText,
		minControlBorderRatio,
		worstControl
	};
}

test('console browser e2e: auth, totp, command palette, rbac, contrast, scoped pwa & offline', async (t) => {
	const coreBin = findCoreBinary();
	const webEntry = path.join(WEB_DIR, 'build', 'index.js');
	assert.equal(fs.existsSync(webEntry), true, 'apps/web/build/index.js missing; run npm run build first');

	const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opsku-console-test-'));
	const screenshotDir = process.env.OPSKU_SCREENSHOT_DIR || '';
	const corePort = await pickFreePort();
	const webPort = await pickFreePort();
	const origin = `http://127.0.0.1:${corePort}`;
	const dbUrl = `sqlite://${path.join(tmpDir, 'opsku.db')}?mode=rwc`;
	const env = {
		...process.env,
		OPSKU_BIND_ADDR: `127.0.0.1:${corePort}`,
		OPSKU_PUBLIC_ORIGIN: origin,
		OPSKU_WEB_UPSTREAM: `http://127.0.0.1:${webPort}`,
		OPSKU_SIGNING_KEY: 'console-test-signing-key-0123456789abcdef',
		OPSKU_ADMIN_TOKEN: 'console-test-admin-token-0123456789',
		DATABASE_URL: dbUrl,
		HOST: '127.0.0.1',
		PORT: String(webPort),
		ORIGIN: origin,
		INTERNAL_API_URL: origin
	};

	const setupCode = execFileSync(coreBin, ['setup-code'], { env, encoding: 'utf8' }).trim();
	assert.ok(setupCode.length >= 8, 'setup-code CLI must emit valid code');

	const webProc = spawn('node', [webEntry], { env, stdio: ['ignore', 'pipe', 'pipe'] });
	await waitTcp(webPort);
	const coreProc = spawn(coreBin, [], { env, stdio: ['ignore', 'pipe', 'pipe'] });
	await waitTcp(corePort);

	const browser = await chromium.launch({
		executablePath: findBrowserExecutable(),
		headless: true,
		args: ['--no-sandbox']
	});

	t.after(async () => {
		await browser.close().catch(() => {});
		coreProc.kill('SIGTERM');
		webProc.kill('SIGTERM');
		fs.rmSync(tmpDir, { recursive: true, force: true });
	});

	// 1. PWA Manifest & Icons must be public & scoped under /opsku/
	const manifestRes = await fetch(`${origin}/opsku/manifest.webmanifest`);
	assert.equal(manifestRes.status, 200, 'manifest.webmanifest must return 200 without auth');
	const manifest = await manifestRes.json();
	assert.equal(manifest.scope, '/opsku/');
	assert.equal(manifest.start_url, '/opsku/dashboard');
	for (const sz of ['icon-192.png', 'icon-512.png']) {
		const iconRes = await fetch(`${origin}/opsku/${sz}`);
		assert.equal(iconRes.status, 200, `${sz} must return 200 without auth`);
	}

	const adminCtx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
	const page = await adminCtx.newPage();

	// 2. Setup initial admin + auth failure + login + session persistence
	await page.goto(`${origin}/opsku/login`, { waitUntil: 'networkidle' });
	await page.getByPlaceholder('Dari perintah opsku-core setup-code').fill(setupCode);
	await page.getByPlaceholder('Administrator OpsKu').fill('Console Admin');
	await page.getByPlaceholder('admin@domain.id').fill('admin@busyra.id');
	await page.getByPlaceholder('Minimal 12 karakter').fill('StrongPass!2026');
	await page.getByRole('button', { name: 'Buat Akun Admin' }).click();
	await page.getByRole('button', { name: 'Masuk', exact: true }).waitFor({ timeout: 10000 });

	// Auth failure check
	await page.getByPlaceholder('nama@domain.id').fill('admin@busyra.id');
	await page.getByPlaceholder('Masukkan kata sandi').fill('WrongPass!9999');
	await page.getByRole('button', { name: 'Masuk', exact: true }).click();
	await page.locator('.status-danger').waitFor({ timeout: 5000 });
	assert.ok(page.url().includes('/opsku/login'));

	// Valid admin login
	await page.getByPlaceholder('Masukkan kata sandi').fill('StrongPass!2026');
	await page.getByRole('button', { name: 'Masuk', exact: true }).click();
	await page.waitForURL(`${origin}/opsku/dashboard`, { timeout: 10000 });
	await page.getByRole('heading', { name: 'Ringkasan Armada' }).waitFor({ timeout: 5000 });

	// Session persistence across reload
	await page.reload({ waitUntil: 'networkidle' });
	await page.getByRole('heading', { name: 'Ringkasan Armada' }).waitFor({ timeout: 5000 });

	// Seed sibling app cache & verify OpsKu Service Worker registers strictly under /opsku/
	await page.evaluate(async () => {
		const sib = await caches.open('sibling-app-v1');
		await sib.put('/other-app/public.json', new Response('{"ok":true}', { status: 200 }));
	});
	const swInfo = await page.evaluate(async () => {
		const reg = await navigator.serviceWorker.ready;
		// Force activate controller check cleanly if needed
		return {
			scope: reg.scope,
			activeState: reg.active?.state || null
		};
	});
	assert.equal(swInfo.scope, `${origin}/opsku/`, 'SW scope must stay bounded to /opsku/');

	// 3. TOTP 2FA setup on /opsku/akun (through StepUpModal) + fresh 2FA login verification
	await page.goto(`${origin}/opsku/akun`, { waitUntil: 'networkidle' });
	await page.getByRole('button', { name: 'Aktifkan 2FA' }).click();
	const stepUpDialog = page.getByRole('dialog', { name: 'Verifikasi Ulang Keamanan' });
	await stepUpDialog.waitFor({ timeout: 5000 });
	await stepUpDialog.getByPlaceholder('Masukkan kata sandi').fill('StrongPass!2026');
	await stepUpDialog.getByRole('button', { name: 'Lanjutkan' }).click();
	const secretEl = page.locator('code').filter({ hasText: /^[A-Z2-7]{16,}$/ }).first();
	await secretEl.waitFor({ timeout: 5000 });
	const totpSecret = (await secretEl.innerText()).trim();
	// Align within one 30s window so monotonic steps (-1 enable, 0 login, +1 reauth) stay valid with zero 30s waits.
	const baseTotpTs = await waitStableTotpSec();
	await page.getByPlaceholder('123456').fill(generateTotp(totpSecret, baseTotpTs - 30));
	await page.getByRole('button', { name: /Konfirmasi & Aktifkan/ }).click();
	await page.getByRole('button', { name: 'Saya sudah menyimpan kode pemulihan' }).waitFor({ timeout: 15000 });
	const recoveryCodes = await page.locator('ul li').allInnerTexts();
	assert.ok(recoveryCodes.length >= 1, 'Recovery codes must be shown once after 2FA enable');
	const backupRecoveryCode = recoveryCodes[0].trim();
	await page.getByRole('button', { name: 'Saya sudah menyimpan kode pemulihan' }).click();

	// Fresh context must hit 2FA challenge step and verify TOTP
	const totpCtx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
	const totpPage = await totpCtx.newPage();
	await totpPage.goto(`${origin}/opsku/login`, { waitUntil: 'networkidle' });
	await totpPage.getByPlaceholder('nama@domain.id').fill('admin@busyra.id');
	await totpPage.getByPlaceholder('Masukkan kata sandi').fill('StrongPass!2026');
	await totpPage.getByRole('button', { name: 'Masuk', exact: true }).click();
	await totpPage.getByRole('heading', { name: 'Verifikasi Dua Faktor' }).waitFor({ timeout: 5000 });
	await totpPage.getByPlaceholder('123456').fill(generateTotp(totpSecret, baseTotpTs));
	await totpPage.getByRole('button', { name: /Verifikasi & Masuk/ }).click();
	await totpPage.waitForURL(`${origin}/opsku/dashboard`, { timeout: 10000 });
	await totpCtx.close();

	// 4. Create viewer user via authenticated admin session to test RBAC + Command Palette + revocation
	// Refresh step-up (/auth/reauth -> /auth/totp/verify -> refresh CSRF) before creating viewer user
	const createViewerStatus = await page.evaluate(
		async ({ totpCode }) => {
			let csrf = (await (await fetch('/opsku/api/v1/auth/me')).json()).csrf;
			const r1 = await fetch('/opsku/api/v1/auth/reauth', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', 'x-opsku-csrf': csrf },
				body: JSON.stringify({ password: 'StrongPass!2026' })
			});
			const j1 = await r1.json();
			if (j1.totp_required) {
				await fetch('/opsku/api/v1/auth/totp/verify', {
					method: 'POST',
					headers: { 'Content-Type': 'application/json', 'x-opsku-csrf': csrf },
					body: JSON.stringify({ code: totpCode })
				});
			}
			csrf = (await (await fetch('/opsku/api/v1/auth/me')).json()).csrf;
			const res = await fetch('/opsku/api/v1/users', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', 'x-opsku-csrf': csrf },
				body: JSON.stringify({
					name: 'Fleet Viewer',
					email: 'viewer@busyra.id',
					password: 'ViewerPass!2026',
					role: 'viewer',
					allow_shell: false,
					email_verified: true
				})
			});
			return { status: res.status, body: await res.json() };
		},
		{ totpCode: generateTotp(totpSecret, baseTotpTs + 30) }
	);
	assert.equal(createViewerStatus.status, 201, `create viewer expected 201, got ${JSON.stringify(createViewerStatus)}`);
	const viewerId = createViewerStatus.body.id;

	// 5. Command Palette keyboard interaction & focus return on Admin desktop
	await page.goto(`${origin}/opsku/dashboard`, { waitUntil: 'networkidle' });
	const trigger = page.getByTestId('cmdk-trigger');
	await trigger.waitFor({ timeout: 5000 });
	await trigger.focus();
	await page.keyboard.press('Control+k');
	const cmdInput = page.getByTestId('cmdk-input');
	await cmdInput.waitFor({ timeout: 5000 });
	await cmdInput.fill('Firewall');
	await page.keyboard.press('Escape');
	await cmdInput.waitFor({ state: 'hidden', timeout: 5000 });
	const activeTestId = await page.evaluate(() => document.activeElement?.getAttribute('data-testid') || '');
	assert.equal(activeTestId, 'cmdk-trigger', 'Focus must return to Command Palette trigger on Escape');

	// Reopen with trigger click, search Firewall & navigate via Enter
	await trigger.click();
	await cmdInput.waitFor({ timeout: 5000 });
	await cmdInput.fill('Firewall');
	await page.keyboard.press('Enter');
	await page.waitForURL(`${origin}/opsku/firewall`, { timeout: 5000 });

	// 6. RBAC isolation check in Viewer context -> forbiddenResults === 0
	const viewerCtx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
	const viewerPage = await viewerCtx.newPage();
	await viewerPage.goto(`${origin}/opsku/login`, { waitUntil: 'networkidle' });
	await viewerPage.getByPlaceholder('nama@domain.id').fill('viewer@busyra.id');
	await viewerPage.getByPlaceholder('Masukkan kata sandi').fill('ViewerPass!2026');
	await viewerPage.getByRole('button', { name: 'Masuk', exact: true }).click();
	await viewerPage.waitForURL(`${origin}/opsku/dashboard`, { timeout: 10000 });

	await viewerPage.getByTestId('cmdk-trigger').click();
	const vCmdInput = viewerPage.getByTestId('cmdk-input');
	await vCmdInput.waitFor({ timeout: 5000 });
	let forbiddenResults = 0;
	for (const probe of ['Pengaturan', 'Users', 'Buat Aturan Alert', 'Kelola Aturan Alert']) {
		await vCmdInput.fill(probe);
		const badCount = await viewerPage
			.locator('[data-testid="cmdk-results"] [data-href="/opsku/settings"], [data-testid="cmdk-results"] [data-href="/opsku/alerts"]')
			.count();
		forbiddenResults += badCount;
	}
	assert.equal(forbiddenResults, 0);
	await viewerPage.keyboard.press('Escape');

	// 7. Responsive viewports & Light/Dark theme contrast audit
	let overflow = 0;
	const viewports = [
		{ name: '360x800', width: 360, height: 800 },
		{ name: '390x844', width: 390, height: 844 },
		{ name: '1280x800', width: 1280, height: 800 }
	];
	for (const vp of viewports) {
		await page.setViewportSize({ width: vp.width, height: vp.height });
		for (const route of ['/opsku/dashboard', '/opsku/servers', '/opsku/alerts', '/opsku/akun']) {
			await page.goto(`${origin}${route}`, { waitUntil: 'networkidle' });
			for (const themeMode of ['light', 'dark']) {
				await page.evaluate((m) => {
					const dark = m === 'dark';
					localStorage.setItem('opsku_theme', dark ? 'dark' : 'light');
					document.documentElement.classList.toggle('dark', dark);
					for (const anim of document.getAnimations()) anim.finish();
				}, themeMode);
				await page.waitForTimeout(200);
				const report = await auditLayoutAndContrast(page, `${route} @ ${vp.name} (${themeMode})`);
				if (report.overflowPx > 0) overflow += 1;
				assert.ok(
					report.minTextRatio >= 4.5,
					`Text contrast < 4.5 on ${report.label}: ${JSON.stringify(report.worstText)}`
				);
				assert.ok(
					report.minControlBorderRatio >= 3.0,
					`UI control contrast < 3.0 on ${report.label}: ${JSON.stringify(report.worstControl)}`
				);
				if (screenshotDir && (route === '/opsku/dashboard' || route === '/opsku/akun')) {
					fs.mkdirSync(screenshotDir, { recursive: true });
					const safeRoute = route.replace(/\W+/g, '_').replace(/^_|_$/g, '');
					await page.screenshot({
						path: path.join(screenshotDir, `${safeRoute}_${vp.name}_${themeMode}.png`),
						fullPage: false
					});
				}
			}
		}
	}
	assert.equal(overflow, 0);

	// 8. Private CacheStorage inspection & offline fallback on an UNVISITED private route (/opsku/databases)
	const cacheInspect = await page.evaluate(async () => {
		const keys = await caches.keys();
		const siblingCache = keys.includes('sibling-app-v1') ? await caches.open('sibling-app-v1') : null;
		const siblingIntact = siblingCache ? Boolean(await siblingCache.match('/other-app/public.json')) : false;

		let privateCacheEntries = 0;
		const offendingUrls = [];
		const privatePatterns = [
			'/opsku/api',
			'/opsku/login',
			'/opsku/auth',
			'__data.json',
			'/opsku/dashboard',
			'/opsku/servers',
			'/opsku/projects',
			'/opsku/databases',
			'/opsku/domains',
			'/opsku/firewall',
			'/opsku/alerts',
			'/opsku/audit',
			'/opsku/lint',
			'/opsku/akun',
			'/opsku/settings'
		];
		for (const k of keys) {
			if (k === 'sibling-app-v1') continue;
			const c = await caches.open(k);
			const reqs = await c.keys();
			for (const r of reqs) {
				const p = new URL(r.url).pathname;
				if (privatePatterns.some((pat) => p === pat || p.startsWith(`${pat}/`) || p.includes('__data.json'))) {
					privateCacheEntries += 1;
					offendingUrls.push(p);
				}
			}
		}
		return { siblingIntact, privateCacheEntries, offendingUrls };
	});
	assert.equal(cacheInspect.siblingIntact, true, 'OpsKu SW must NEVER delete sibling app caches');
	const privateCacheEntries = cacheInspect.privateCacheEntries;
	assert.equal(
		privateCacheEntries,
		0,
		`Private responses leaked into CacheStorage: ${JSON.stringify(cacheInspect.offendingUrls)}`
	);

	// Navigate while offline to unvisited private route /opsku/databases
	await adminCtx.setOffline(true);
	await page.goto(`${origin}/opsku/databases`, { waitUntil: 'domcontentloaded' });
	const offlineText = await page.locator('h1').textContent();
	const renderedOfflinePage = Boolean(offlineText && offlineText.includes('Koneksi Terputus'));
	assert.equal(renderedOfflinePage, true);
	await adminCtx.setOffline(false);

	// 9. Revoke viewer user (via recovery_code step-up) -> active viewer session must fail on reload
	const disableStatus = await page.evaluate(
		async ({ recoveryCode, uid }) => {
			let csrf = (await (await fetch('/opsku/api/v1/auth/me')).json()).csrf;
			const r1 = await fetch('/opsku/api/v1/auth/reauth', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', 'x-opsku-csrf': csrf },
				body: JSON.stringify({ password: 'StrongPass!2026' })
			});
			const j1 = await r1.json();
			if (j1.totp_required) {
				await fetch('/opsku/api/v1/auth/totp/verify', {
					method: 'POST',
					headers: { 'Content-Type': 'application/json', 'x-opsku-csrf': csrf },
					body: JSON.stringify({ recovery_code: recoveryCode })
				});
			}
			csrf = (await (await fetch('/opsku/api/v1/auth/me')).json()).csrf;
			const res = await fetch(`/opsku/api/v1/users/${uid}`, {
				method: 'PATCH',
				headers: { 'Content-Type': 'application/json', 'x-opsku-csrf': csrf },
				body: JSON.stringify({ active: false })
			});
			return res.status;
		},
		{ recoveryCode: backupRecoveryCode, uid: viewerId }
	);
	assert.equal(disableStatus, 200);
	await viewerPage.goto(`${origin}/opsku/dashboard`, { waitUntil: 'networkidle' });
	assert.ok(viewerPage.url().includes('/opsku/login'), 'Disabled viewer must be kicked to login');
	await viewerCtx.close();

	// 10. Logout + Back button must never reveal private page
	await page.setViewportSize({ width: 1280, height: 800 });
	await page.goto(`${origin}/opsku/dashboard`, { waitUntil: 'networkidle' });
	await page.getByRole('button', { name: 'Keluar' }).first().click();
	await page.waitForURL(`${origin}/opsku/login`, { timeout: 10000 });
	await page.goBack({ waitUntil: 'networkidle' });
	assert.ok(page.url().includes('/opsku/login'), 'Browser Back after logout must stay on login');
});
