// End-to-end browser test. Starts the real nullbin binary (with the real
// embedded bundles and the real headers) and drives Chrome through every
// page. It fails on:
//   - any Content-Security-Policy violation
//   - any request to an origin other than the nullbin server
//   - any console error or warning, or uncaught page error
//
// Requirements: `npm run build` first; Go on PATH (or NB_TEST_BINARY set to
// a built binary); Google Chrome installed (or CHROME_PATH set).

import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, execFileSync, type ChildProcess } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import net from 'node:net';
import { crc32, deflateSync } from 'node:zlib';
import { createServer, type Server } from 'node:http';
import { frontendHeaders } from '../../frontend.mjs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { chromium, type Browser, type BrowserContext, type Page } from 'playwright-core';
import { UPLOAD_CHUNK, rechunk } from '../../src/api.ts';
import { preparePaste } from '../../src/crypto.ts';
import { encodeKeyFragment } from '../../src/link.ts';
import { loadSodium } from '../../src/sodium.ts';

const EXPECTED_CSP =
  "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; connect-src 'self'; " +
  "img-src 'self' blob: data:; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; " +
  "require-trusted-types-for 'script'; trusted-types 'none'";

const root = path.resolve(import.meta.dirname, '..', '..', '..');
let tmp = '';
let server: ChildProcess | null = null;
let serverLog = '';
let browser: Browser;
let origin = '';
let apiOrigin = '';
let frontend: Server | null = null;
let restartAPI: () => Promise<void>;
const split = process.env['NB_TEST_SPLIT'] === '1';
// Markup in the message of the day must stay literal text.
const MOTD = 'Maintenance Friday <img src=x onerror=alert(1)> & <b>bold</b>';

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const addr = s.address();
      s.close(() => (typeof addr === 'object' && addr ? resolve(addr.port) : reject(new Error('no port'))));
    });
  });
}

before(async () => {
  assert.ok(existsSync(path.join(root, 'internal', 'assets', 'dist', 'app.js')), 'run `npm run build` first');
  tmp = await mkdtemp(path.join(tmpdir(), 'nullbin-browser-'));
  let bin = process.env['NB_TEST_BINARY'] ?? '';
  if (!bin) {
    bin = path.join(tmp, process.platform === 'win32' ? 'nullbin.exe' : 'nullbin');
    execFileSync('go', ['build', '-trimpath', '-o', bin, './cmd/nullbin'], { cwd: root, stdio: 'inherit' });
  }
  const port = await freePort();
  apiOrigin = `http://127.0.0.1:${port}`;
  origin = split ? `http://127.0.0.1:${await freePort()}` : apiOrigin;
  // The server refuses unknown NULLBIN_* variables, so pass only its own.
  const env: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(process.env)) if (!k.startsWith('NULLBIN_')) env[k] = v;
  env['NULLBIN_LISTEN_ADDR'] = `127.0.0.1:${port}`;
  env['NULLBIN_DATA_DIR'] = path.join(tmp, 'data');
  env['NULLBIN_MOTD'] = MOTD;
  if (split) {
    // The frontend build accepts a plain-HTTP API origin on this computer
    // only when asked (frontend.mjs).
    process.env['NULLBIN_LOCAL_TEST_HTTP'] = '1';
    env['NULLBIN_API_ONLY'] = 'true';
    env['NULLBIN_FRONTEND_ORIGIN'] = origin;
    // Built into the temporary directory: web/dist stays as it was.
    execFileSync(process.execPath, ['web/build.mjs', '--frontend-only', `--out-dir=${path.join(tmp, 'frontend')}`], { cwd: root, env: { ...process.env, NULLBIN_API_ORIGIN: apiOrigin }, stdio: 'inherit' });
    const directory = path.join(tmp, 'frontend', 'dist');
    const manifest = JSON.parse(await readFile(path.join(directory, 'version.json'), 'utf8')) as { js: string; css: string };
    const files = new Map<string, { bytes: Buffer; type: string }>();
    for (const [name, type] of [['/index.html', 'text/html; charset=utf-8'], [manifest.js, 'text/javascript'], [manifest.css, 'text/css'], ['/version.json', 'application/json']] as const) {
      files.set(name, { bytes: await readFile(path.join(directory, name)), type });
    }
    frontend = createServer((req, res) => {
      const pathname = new URL(req.url ?? '/', origin).pathname;
      const name = pathname === '/' || pathname === '/chat' || pathname === '/agent' || /^\/(p|d|r)\/[0-9a-f]{32}$/.test(pathname) ? '/index.html' : pathname;
      const file = files.get(name);
      for (const [k, v] of Object.entries(frontendHeaders(apiOrigin))) res.setHeader(k, v);
      res.setHeader('Cache-Control', name.startsWith('/assets/') ? 'public, max-age=31536000, immutable' : 'no-store');
      if (!file) { res.writeHead(404); res.end('Not found'); return; }
      res.setHeader('Content-Type', file.type); res.setHeader('Content-Length', file.bytes.length);
      res.end(req.method === 'HEAD' ? undefined : file.bytes);
    });
    await new Promise<void>((resolve) => frontend!.listen(Number(new URL(origin).port), '127.0.0.1', resolve));
  }
  restartAPI = async () => {
    if (server && server.exitCode === null) {
      const exited = new Promise<void>((resolve) => server!.once('exit', () => resolve()));
      server.kill();
      await exited;
    }
    server = spawn(bin, [], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    server.stdout?.on('data', (d) => (serverLog += String(d)));
    server.stderr?.on('data', (d) => (serverLog += String(d)));
    for (let i = 0; ; i++) {
      try {
        if ((await fetch(`${apiOrigin}/api/v1/version`)).ok) break;
      } catch {
        // not up yet
      }
      if (i > 100) throw new Error(`server did not start:\n${serverLog}`);
      await new Promise((r) => setTimeout(r, 100));
    }
  };
  await restartAPI();

  const executablePath = process.env['CHROME_PATH'];
  browser = await chromium.launch(executablePath ? { executablePath } : { channel: 'chrome' });
});

after(async () => {
  await browser?.close();
  server?.kill();
  if (frontend) await new Promise<void>((resolve) => frontend!.close(() => resolve()));
  if (tmp) await rm(tmp, { recursive: true, force: true }).catch(() => {});
});

interface Sent {
  method: string;
  path: string;
  headers: Record<string, string>;
  body: Buffer | null;
}

interface Harness {
  context: BrowserContext;
  page: Page;
  apiCalls: string[];
  /** Every request to the paste API, with headers and body. */
  sent: Sent[];
  /** Asserts no CSP violations, external requests or console problems so far. */
  check: (allow?: RegExp) => Promise<void>;
}

async function open(options: { colorScheme?: 'light' | 'dark'; noFileSystemAccess?: boolean; hasTouch?: boolean } = {}): Promise<Harness> {
  const context = await browser.newContext({ acceptDownloads: true, colorScheme: options.colorScheme ?? 'light', hasTouch: options.hasTouch ?? false });
  const page = await context.newPage();
  const problems: string[] = [];
  const apiCalls: string[] = [];
  const sent: Sent[] = [];

  // Runs before any page script in every document (injected by the
  // browser, so the page's CSP does not apply to it).
  await page.addInitScript((noFsa: boolean) => {
    const w = window as unknown as { __csp: string[] };
    w.__csp = [];
    document.addEventListener('securitypolicyviolation', (e) => {
      w.__csp.push(`${e.violatedDirective} blocked ${e.blockedURI}`);
    });
    if (noFsa) Object.defineProperty(window, 'showSaveFilePicker', { value: undefined });
  }, options.noFileSystemAccess ?? false);

  // The whole context: requests from workers count too.
  context.on('request', (req) => {
    const u = new URL(req.url());
    if (u.protocol === 'data:' || u.protocol === 'blob:') return;
    if (u.origin !== origin && !(split && u.origin === apiOrigin && u.pathname.startsWith('/api/v1/'))) problems.push(`request to another origin: ${req.url()}`);
    if ((u.pathname.startsWith('/api/v1/pastes') || u.pathname.startsWith('/api/v1/rooms')) && req.method() !== 'OPTIONS') {
      apiCalls.push(`${req.method()} ${u.pathname}`);
      sent.push({ method: req.method(), path: u.pathname, headers: req.headers(), body: req.postDataBuffer() });
    }
  });
  page.on('console', (msg) => {
    if (msg.type() !== 'error' && msg.type() !== 'warning') return;
    // Chrome warns about Permissions-Policy features it does not implement
    // on this platform (for example web-share on Linux). Denying them is
    // still correct where they exist, so these warnings are expected.
    if (/^Error with Permissions-Policy header: Unrecognized feature: '[a-z-]+'\.$/.test(msg.text())) return;
    problems.push(`console ${msg.type()}: ${msg.text()}`);
  });
  page.on('pageerror', (err) => problems.push(`page error: ${err.message}`));

  const check = async (allow?: RegExp) => {
    const csp = (await page.evaluate(() => (window as unknown as { __csp: string[] }).__csp)) ?? [];
    const remaining = problems.filter((p) => !(allow && allow.test(p)));
    assert.deepEqual([...csp.map((c) => `CSP violation: ${c}`), ...remaining], []);
  };
  return { context, page, apiCalls, sent, check };
}

async function goto(h: Harness, url: string) {
  const resp = await h.page.goto(url);
  assert.ok(resp, `no response for ${url}`);
  const headers = resp.headers();
  assert.equal(headers['content-security-policy'], split ? EXPECTED_CSP.replace("connect-src 'self';", `connect-src 'self' ${apiOrigin};`) : EXPECTED_CSP, 'page is served with the real CSP');
  assert.equal(headers['referrer-policy'], 'no-referrer');
  assert.equal(headers['x-content-type-options'], 'nosniff');
  // The module script (and so libsodium) has loaded once the page leaves the loading state.
  await h.page.waitForSelector('#loading', { state: 'hidden' });
}

interface CreateOptions {
  text?: string;
  password?: string;
  burn?: boolean;
  maxReads?: number;
  discussion?: boolean;
  expiry?: string;
  file?: { name: string; mimeType: string; buffer: Buffer };
  files?: { name: string; mimeType: string; buffer: Buffer }[];
}

async function createPaste(o: CreateOptions): Promise<{ share: string; del: string }> {
  const h = await open();
  await goto(h, `${origin}/`);
  if (o.text !== undefined) await h.page.fill('#text', o.text);
  if (o.file) await h.page.setInputFiles('#file', o.file);
  if (o.files) await h.page.setInputFiles('#file', o.files);
  if (o.burn) await h.page.check('#burn');
  if (o.maxReads !== undefined) await h.page.fill('#burn-reads', String(o.maxReads));
  if (o.discussion) await h.page.check('#discussion');
  if (o.password) {
    await h.page.check('#password-switch');
    await h.page.fill('#password', o.password);
  }
  if (o.expiry) await h.page.selectOption('#expiry', o.expiry);
  await h.page.click('#create-submit');
  await h.page.waitForSelector('#result', { state: 'visible', timeout: 60_000 });
  const share = `${await h.page.textContent('#share-server')}${await h.page.textContent('#share-key')}`;
  const del = await h.page.inputValue('#delete-link');
  if (o.discussion) assert.match((await h.page.textContent('#result-chips')) ?? '', /Comments/);
  if (o.burn) {
    const reads = o.maxReads ?? 1;
    assert.match(await h.page.textContent('#result-chips') ?? '', new RegExp(`Burn after ${reads} ${reads === 1 ? 'open' : 'opens'}`));
    const request = h.sent.find((entry) => entry.method === 'POST' && entry.path === '/api/v1/pastes');
    const body = JSON.parse(request!.body!.toString('utf8')) as { max_reads?: number };
    assert.equal(body.max_reads ?? 1, reads, 'the requested open limit reaches the API');
  }
  assert.equal(new URL(share).origin, origin);
  assert.equal(new URL(del).origin, origin);
  assert.equal(await h.page.inputValue('#text'), '', 'plaintext cleared from the form');
  assert.equal(await h.page.inputValue('#password'), '', 'password cleared from the form');
  // The upload never carries the plaintext.
  for (const s of h.sent) {
    if (s.body && o.text) assert.ok(!s.body.toString('latin1').includes(o.text), `${s.method} ${s.path} carries plaintext`);
  }
  await h.check();
  await h.context.close();
  return { share, del };
}

/** The text shown in the viewer, line by line (line numbers excluded). */
async function viewerText(page: Page): Promise<string> {
  return page.evaluate(() => [...document.querySelectorAll('#view-text .nb-lc')].map((e) => e.textContent).join('\n'));
}

async function unlock(page: Page, password: string) {
  await page.waitForSelector('#gate-password', { state: 'visible' });
  await page.fill('#view-password', password);
  await page.press('#view-password', 'Enter');
}

const ID = '[0-9a-f]{32}';
const KEY = '[A-Za-z0-9_-]{43}';

test('the page carries its Content-Security-Policy as a meta tag too, equal to the header', async () => {
  // A proxy that strips the header must leave the policy enforced.
  const resp = await fetch(`${origin}/`);
  const header = resp.headers.get('content-security-policy') ?? '';
  const html = await resp.text();
  const metas = [...html.matchAll(/<meta http-equiv="Content-Security-Policy" content="([^"]*)">/g)].map((m) => m[1]);
  assert.equal(metas.length, 1);
  assert.equal(metas[0], header.replace("frame-ancestors 'none'; ", ''));
  assert.ok(html.indexOf('http-equiv="Content-Security-Policy"') < html.indexOf('<link'), 'before any stylesheet');
});

test('negative control: the harness detects CSP violations', async () => {
  const h = await open();
  await goto(h, `${origin}/`);
  await h.page.evaluate(() => {
    const s = document.createElement('script');
    try {
      s.textContent = 'window.__ran = 1';
    } catch {
      // Trusted Types refuse the script text itself; that is reported too.
    }
    document.body.append(s);
  });
  await h.page.waitForFunction(() => (window as unknown as { __csp: string[] }).__csp.length > 0);
  const ran = await h.page.evaluate(() => (window as unknown as { __ran?: number }).__ran);
  assert.equal(ran, undefined, 'inline script must not run');
  await assert.rejects(h.check(), 'check() must report the violation');
  await h.context.close();
});

test('the browser itself blocks HTML injection and isolates the page', async () => {
  const h = await open();
  await goto(h, `${origin}/`);
  await h.page.waitForSelector('#create', { state: 'visible' });
  // Trusted Types: assigning a string to an HTML sink throws.
  const blocked = await h.page.evaluate(() => {
    try {
      document.createElement('div').innerHTML = '<img src=x>';
      return false;
    } catch {
      return true;
    }
  });
  assert.equal(blocked, true, 'innerHTML must be refused by Trusted Types');
  const workerRefused = await h.page.evaluate(() => {
    const url = URL.createObjectURL(new Blob(['postMessage(1)'], { type: 'text/javascript' }));
    try { new Worker(url); return false; } catch { return true; } finally { URL.revokeObjectURL(url); }
  });
  assert.equal(workerRefused, true, 'the page can start no workers: none are needed');
  assert.equal(await h.page.evaluate(() => crossOriginIsolated), true, 'COOP + COEP isolate the page');
  await h.context.close();
});

test('leaving clears paste drafts, generated links, password gates and management controls', async (t) => {
  await restartAPI();
  t.after(() => restartAPI());
  const leave = (h: Harness) => h.page.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true })));
  const draft = await open();
  await goto(draft, `${origin}/`);
  await draft.page.fill('#text', 'private draft');
  await draft.page.check('#password-switch');
  await draft.page.fill('#password', 'draft password');
  await draft.page.setInputFiles('#file', { name: 'draft.txt', mimeType: 'text/plain', buffer: Buffer.from('note') });
  await leave(draft);
  for (const field of ['#text', '#password']) assert.equal(await draft.page.inputValue(field), '');
  assert.equal(await draft.page.textContent('#file-list'), '');
  await draft.check();
  await draft.context.close();

  const creator = await open();
  await goto(creator, `${origin}/`);
  await creator.page.fill('#text', 'password-protected paste');
  await creator.page.check('#password-switch');
  await creator.page.fill('#password', 'reader password');
  await creator.page.click('#create-submit');
  await creator.page.waitForSelector('#result:not([hidden])', { timeout: 60_000 });
  const share = (await creator.page.textContent('#share-link'))!;
  await creator.page.click('#result-qr');
  assert.equal(await creator.page.textContent('#qr-link'), share);
  await leave(creator);
  assert.equal(await creator.page.textContent('#share-link'), '');
  assert.equal(await creator.page.inputValue('#delete-link'), '');
  assert.equal(await creator.page.getAttribute('#result-email', 'href'), null);
  assert.equal(await creator.page.textContent('#qr-link'), '');
  assert.equal(await creator.page.locator('#qr-image svg').count(), 0);
  await creator.check();
  await creator.context.close();

  const gate = await open();
  await goto(gate, share);
  await gate.page.fill('#view-password', 'partial');
  await leave(gate);
  assert.equal(await gate.page.inputValue('#view-password'), '');
  assert.ok(await gate.page.isHidden('#gate-password'));
  await gate.check();
  await gate.context.close();

  const reader = await open();
  await goto(reader, share);
  await unlock(reader.page, 'reader password');
  await reader.page.waitForSelector('#view-content:not([hidden])', { timeout: 60_000 });
  await leave(reader);
  assert.equal(await reader.page.textContent('#view-content'), '');
  assert.ok(await reader.page.isVisible('#problem'));
  await leave(reader); // leaving the cleared history entry is safe too
  await reader.check();
  await reader.context.close();

  const separate = await open();
  await goto(separate, `${origin}/`);
  await separate.page.fill('#text', 'separate links');
  await separate.page.check('#recipients');
  await separate.page.click('#create-submit');
  await separate.page.waitForSelector('#recipient-list li');
  const management = await separate.page.inputValue('#delete-link');
  await leave(separate);
  assert.equal(await separate.page.textContent('#recipient-list'), '');
  assert.equal(await separate.page.inputValue('#delete-link'), '');
  await separate.check();
  await separate.context.close();

  const owner = await open();
  await goto(owner, management);
  await owner.page.waitForSelector('#recipient-status li');
  await leave(owner);
  assert.equal(await owner.page.textContent('#recipient-status'), '');
  assert.ok(await owner.page.isHidden('#delete-confirm'));
  await owner.check();
  await owner.context.close();
});

test('reloading an opened paste explains why the key is gone', async () => {
  const { share } = await createPaste({ text: 'reload me' });
  const h = await open();
  await goto(h, share);
  await h.page.waitForSelector('#view-content:not([hidden])', { timeout: 60_000 });
  assert.equal(new URL(h.page.url()).hash, '', 'the key left the address bar');
  await h.page.reload();
  await h.page.waitForSelector('#problem', { state: 'visible' });
  assert.match(await h.page.textContent('#problem-text') ?? '', /reloading the page or copying the address loses it\. Open the original link again/);
  await h.page.goto('about:blank');
  await goto(h, share.replace(/#.*/, '#damaged'));
  await h.page.waitForSelector('#problem', { state: 'visible' });
  assert.match(await h.page.textContent('#problem-text') ?? '', /after the #, and it’s damaged\. Ask the sender/);
  await h.check();
  await h.context.close();
});

test('every page loads under the CSP with no external requests', async () => {
  const id = '0123456789abcdef0123456789abcdef';
  const pages: [string, string, RegExp | null][] = [
    [`${origin}/`, '#create', null],
    [`${origin}/p/${id}`, '#problem', /incomplete/],
    [`${origin}/d/${id}`, '#problem', /incomplete/],
    [`${origin}/d/${id}#${'A'.repeat(43)}`, '#problem', /older version/],
    [`${origin}/d/${id}#d.${'A'.repeat(43)}`, '#delete', null],
  ];
  for (const [url, visible, problem] of pages) {
    for (const colorScheme of ['light', 'dark'] as const) {
      const h = await open({ colorScheme });
      await goto(h, url);
      await h.page.waitForSelector(visible, { state: 'visible' });
      assert.equal(await h.page.getAttribute('html', 'data-bs-theme'), colorScheme, 'theme follows prefers-color-scheme');
      if (problem) assert.match((await h.page.textContent('#problem-title')) ?? '', problem);
      await h.check();
      await h.context.close();
    }
  }
});

test('the message of the day shows on every page as plain text, labelled as the operator’s', async () => {
  for (const page of ['/', '/chat', '/agent', `/p/${'0'.repeat(32)}`]) {
    const h = await open();
    const motdRequests: { url: string; headers: Record<string, string> }[] = [];
    h.context.on('request', (req) => { if (req.url().endsWith('/api/v1/motd')) motdRequests.push({ url: req.url(), headers: req.headers() }); });
    await goto(h, `${origin}${page}`);
    await h.page.waitForSelector('#motd', { state: 'visible' });
    assert.equal(await h.page.textContent('#motd-text'), MOTD, page);
    assert.match((await h.page.textContent('#motd')) ?? '', /From this site’s operator/);
    // Nothing in it became an element.
    assert.equal(await h.page.locator('#motd img, #motd b').count(), 0, page);
    // Fetched from the API, wherever it is hosted, with no cookie or referrer.
    assert.equal(motdRequests.length, 1, page);
    assert.equal(new URL(motdRequests[0]!.url).origin, apiOrigin);
    assert.ok(!motdRequests[0]!.headers['cookie'], 'no cookie');
    assert.ok(!motdRequests[0]!.headers['referer'], 'no referrer');
    await h.check(page.startsWith('/p/') ? /status of 404/ : undefined);
    await h.context.close();
  }
});

test('Use with Agent: the navbar opens a prompt for this instance, its API named when hosted apart', async () => {
  const h = await open();
  await goto(h, `${origin}/`);
  await h.page.click('.nb-nav [data-nav="agent"]');
  await h.page.waitForURL(`${origin}/agent`);
  await h.page.waitForSelector('#agent', { state: 'visible' });
  assert.equal(await h.page.isVisible('#create'), false);
  assert.equal(await h.page.getAttribute('.nb-nav [data-nav="agent"]', 'aria-current'), 'page');
  const prompt = (await h.page.textContent('#agent-prompt')) ?? '';
  assert.ok(prompt.includes('https://github.com/Nulliance/nullbin-cli'), 'the prompt points at the CLI README');
  if (split) {
    assert.ok(prompt.includes(`Website (where share links open): ${origin}`));
    assert.ok(prompt.includes(`API server: ${apiOrigin}`));
  } else {
    assert.ok(prompt.includes(`instance this prompt was copied from: ${origin}`));
    assert.ok(!prompt.includes('API server'));
  }
  // The page only shows text: it calls no API.
  assert.deepEqual(h.apiCalls, []);
  await h.check();
  await h.context.close();
});

test('the footer Version link reaches the API and reports its version', async () => {
  const h = await open();
  await goto(h, `${origin}/`);
  const report = await h.page.getAttribute('.nb-foot-link[href^="mailto:"]', 'href');
  assert.equal(report, 'mailto:hi@jacobzymet.com?subject=Nullbin%20vulnerability%20report');
  const href = await h.page.getAttribute('.nb-foot-link[href$="/api/v1/version"]', 'href');
  assert.ok(href);
  // The footer names the version in plain words, such as "Nullbin v1.2.3".
  assert.match((await h.page.textContent('.nb-foot-link[href$="/api/v1/version"]')) ?? '', /^Nullbin [0-9A-Za-z][0-9A-Za-z.+_-]*$/);
  const url = new URL(href, `${origin}/`);
  assert.equal(url.origin, apiOrigin, 'the link must point at the API, wherever it is hosted');
  const resp = await fetch(url);
  assert.equal(resp.status, 200);
  const body = (await resp.json()) as Record<string, unknown>;
  assert.equal(typeof body['version'], 'string');
  if (split) assert.equal(body['mode'], 'api');
  await h.check();
  await h.context.close();
});

test('text paste: encrypt, share, decrypt; HTML in the paste stays text', async () => {
  const text = 'Grüße 🔐\n<img src=x onerror="window.__pwned=1"><script>window.__pwned=2</script>\n\ttabs   and spaces';
  const { share, del } = await createPaste({ text, expiry: '300' });
  assert.match(share, new RegExp(`^${origin}/p/${ID}#${KEY}$`));
  assert.match(del, new RegExp(`^${origin}/d/${ID}#d\\.${KEY}$`));

  const h = await open();
  await goto(h, share);
  await h.page.waitForSelector('#view-text-card', { state: 'visible' });
  assert.equal(await viewerText(h.page), text);
  assert.equal(await h.page.locator('#view-text img, #view-text script').count(), 0, 'no elements created from paste content');
  assert.equal(await h.page.evaluate(() => (window as unknown as { __pwned?: number }).__pwned), undefined);
  assert.ok(!h.page.url().includes('#'), 'fragment removed from the address bar');
  assert.deepEqual(h.apiCalls, [`GET ${new URL(share).pathname.replace('/p/', '/api/v1/pastes/')}`]);
  assert.deepEqual(await h.page.locator('.nb-paste-actions > .btn span').allTextContents(), ['New', 'Clone', 'Raw text', 'Save document', 'Email', 'QR code']);
  const mail = new URL((await h.page.getAttribute('#view-email', 'href'))!);
  assert.ok(mail.searchParams.get('body')!.includes(share));
  assert.ok(!mail.searchParams.get('body')!.includes(text));
  await h.page.click('#view-qr');
  assert.equal(await h.page.textContent('#qr-link'), share, 'QR keeps the key removed from the address bar');
  assert.equal(await h.page.locator('#qr-image svg').count(), 1);
  await h.page.keyboard.press('Escape');
  await h.page.waitForSelector('#qr-image svg', { state: 'detached' });
  assert.equal(await h.page.locator('#qr-image svg').count(), 0, 'closing removes the secret QR content');
  assert.ok(await h.page.locator('#view-qr').evaluate((button) => button === document.activeElement));
  const [raw] = await Promise.all([h.page.waitForEvent('popup'), h.page.click('#view-raw')]);
  await raw.waitForLoadState('domcontentloaded');
  assert.ok(raw.url().startsWith('blob:'));
  assert.equal(await raw.locator('body').textContent(), text);
  assert.equal(await raw.locator('script, img').count(), 0, 'raw content stays inert');
  assert.equal(await raw.evaluate(() => window.opener), null);
  await raw.close();
  const [saved] = await Promise.all([h.page.waitForEvent('download'), h.page.click('#text-download')]);
  assert.equal(await readFile(await saved.path(), 'utf8'), text);
  await h.page.click('#wrap-toggle');
  assert.equal(await h.page.getAttribute('#wrap-toggle', 'aria-pressed'), 'false');
  await h.page.click('#view-clone');
  await h.page.waitForSelector('#create:not([hidden])');
  assert.equal(new URL(h.page.url()).pathname, '/');
  assert.equal(await h.page.inputValue('#text'), text);
  assert.equal(await h.page.isChecked('#password-switch'), false);
  assert.equal(await h.page.isChecked('#burn'), false);
  assert.equal(await h.page.isChecked('#discussion'), false);
  assert.equal(h.apiCalls.length, 1, 'cloning makes a draft without fetching or publishing');
  const left = await h.page.evaluate(() => ({
    view: document.getElementById('view')!.textContent!,
    email: document.getElementById('view-email')!.getAttribute('href'),
  }));
  assert.ok(!left.view.includes(text), 'the opened text leaves the page when cloning');
  assert.equal(left.email, null, 'the secret link leaves the page when cloning');
  await h.page.fill('#text', 'Edited clone');
  await h.page.click('#create-submit');
  await h.page.waitForSelector('#result:not([hidden])');
  const clonedShare = `${await h.page.textContent('#share-server')}${await h.page.textContent('#share-key')}`;
  assert.notEqual(clonedShare, share, 'publishing the clone creates a new ID and key');
  const resultMail = new URL((await h.page.getAttribute('#result-email', 'href'))!);
  assert.ok(resultMail.searchParams.get('body')!.includes(clonedShare));
  await h.page.click('#result-qr');
  assert.equal(await h.page.textContent('#qr-link'), clonedShare);
  await h.page.click('#qr-close');
  await h.check();
  await h.context.close();
});

test('decrypted text reveals once, stays usable during motion, and respects reduced motion', async () => {
  const text = 'Read immediately.\nGrüße 🔐 — 中文';
  const { share } = await createPaste({ text });
  for (const reducedMotion of ['no-preference', 'reduce'] as const) {
    const h = await open();
    await h.page.emulateMedia({ reducedMotion });
    await goto(h, share);
    await h.page.waitForSelector('#view-text-card:not([hidden])');
    assert.equal(await viewerText(h.page), text, 'the real text is available throughout the animation');
    assert.ok(await h.page.isEnabled('#text-copy'));
    assert.ok(await h.page.isEnabled('#text-download'));
    assert.equal(await h.page.locator('#view-text').evaluate((box) => getComputedStyle(box).animationName), reducedMotion === 'reduce' ? 'none' : 'nb-decode');
    await h.page.locator('#view-text').evaluate(async (box) => {
      await Promise.all(box.getAnimations().map((animation) => animation.finished));
    });
    const settled = await h.page.locator('#view-text').evaluate((box) => {
      const style = getComputedStyle(box);
      return { filter: style.filter, opacity: style.opacity, clip: style.clipPath };
    });
    assert.deepEqual(settled, { filter: 'none', opacity: '1', clip: 'none' });
    await h.page.click('#wrap-toggle');
    assert.equal(await h.page.locator('#view-text').evaluate((box) => box.getAnimations().length), 0, 'changing text wrapping does not replay the reveal');
    await h.check();
    await h.context.close();
  }
});

test('hostile file names stay inert text, and the file limit holds', async () => {
  const h = await open();
  await goto(h, `${origin}/`);
  const hostile = [
    '<img src=x onerror="document.title=\'pwned\'">.txt',
    '"><svg onload=alert(1)>.png',
    "'); alert(1); ('.js",
    'invoice\u202Efdp.exe',
    '{{constructor.constructor("alert(1)")()}}',
  ];
  await h.page.setInputFiles('#file', hostile.map((name) => ({ name, mimeType: 'text/plain', buffer: Buffer.from('x') })));
  const shown = await h.page.locator('#file-list .nb-file-chip-name').allTextContents();
  assert.deepEqual(shown, hostile, 'names are shown exactly as text');
  assert.equal(await h.page.locator('#file-list img, #file-list svg:not(.nb-i), #file-list script').count(), 0, 'no element was injected');
  assert.equal(await h.page.locator('#file-list .nb-chip-x').first().getAttribute('aria-label'), `Remove ${hostile[0]}`);
  assert.notEqual(await h.page.title(), 'pwned');
  // Up to the limit, then refused as a whole.
  await h.page.setInputFiles('#file', Array.from({ length: 95 }, (_, i) => ({ name: `f${i}`, mimeType: 'text/plain', buffer: Buffer.from('') })));
  assert.equal(await h.page.locator('#file-list li').count(), 100);
  await h.page.setInputFiles('#file', { name: 'one-too-many', mimeType: 'text/plain', buffer: Buffer.from('') });
  assert.equal(await h.page.locator('#file-list li').count(), 100, 'the 101st file is refused');
  assert.match((await h.page.textContent('#error-banner')) ?? '', /up to 100 files/);
  await h.check();
  await h.context.close();
});

test('several files travel as one verified zip with clean names', async () => {
  const big = Buffer.alloc(200_000);
  for (let i = 0; i < big.length; i++) big[i] = (i * 13 + 5) & 0xff;
  const files = [
    { name: 'notes.txt', mimeType: 'text/plain', buffer: Buffer.from('hello') },
    { name: 'data.bin', mimeType: 'application/octet-stream', buffer: big },
    { name: String.raw`..\..\evil.sh`, mimeType: 'text/plain', buffer: Buffer.from('#!/bin/sh') },
  ];
  const { share } = await createPaste({ text: 'three files', files });

  const h = await open({ noFileSystemAccess: true });
  await goto(h, share);
  await h.page.waitForSelector('#view-file-card', { state: 'visible', timeout: 60_000 });
  assert.equal(await h.page.textContent('#view-filename'), '3 files.zip');
  assert.equal(await h.page.textContent('#view-mime'), 'application/zip');
  const [download] = await Promise.all([h.page.waitForEvent('download'), h.page.click('#save-file')]);
  assert.equal(download.suggestedFilename(), '3 files.zip');
  const zip = await readFile(await download.path());
  // Read the central directory independently of the code that wrote it.
  const eocd = zip.length - 22;
  assert.equal(zip.readUInt32LE(eocd), 0x06054b50);
  const entries: { name: string; data: Buffer }[] = [];
  for (let i = 0, p = zip.readUInt32LE(eocd + 16); i < zip.readUInt16LE(eocd + 10); i++) {
    const size = zip.readUInt32LE(p + 24);
    const nameLen = zip.readUInt16LE(p + 28);
    const local = zip.readUInt32LE(p + 42);
    const name = zip.subarray(p + 46, p + 46 + nameLen).toString('utf8');
    const start = local + 30 + zip.readUInt16LE(local + 26);
    entries.push({ name, data: zip.subarray(start, start + size) });
    p += 46 + nameLen;
  }
  assert.deepEqual(entries.map((e) => e.name), ['notes.txt', 'data.bin', '_.._evil.sh']);
  for (const [i, e] of entries.entries()) assert.ok(e.data.equals(files[i]!.buffer), `${e.name} matches`);
  await h.check();
  await h.context.close();
});

/** A real, decodable PNG with a red pixel in its first row. */
function makePng(width: number, height: number): Buffer {
  const chunk = (type: string, data: Buffer) => {
    const body = Buffer.concat([Buffer.from(type, 'latin1'), data]);
    const out = Buffer.alloc(4 + body.length + 4);
    out.writeUInt32BE(data.length, 0);
    body.copy(out, 4);
    out.writeUInt32BE(crc32(body), 4 + body.length);
    return out;
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr.set([8, 6, 0, 0, 0], 8);
  const raw = Buffer.alloc(height * (1 + width * 4));
  raw.set([255, 0, 0, 255], 1);
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk('IHDR', ihdr), chunk('IDAT', deflateSync(raw)), chunk('IEND', Buffer.alloc(0))]);
}

/** Pastes into the focused element (or the page), as the browser would. */
async function pasteInto(page: Page, selector: string | null, files: { name: string; type: string; bytes: number[] }[], text = '') {
  return page.evaluate(({ selector, files, text }) => {
    const data = new DataTransfer();
    for (const f of files) data.items.add(new File([new Uint8Array(f.bytes)], f.name, { type: f.type }));
    if (text) data.setData('text/plain', text);
    const target = selector ? document.querySelector(selector)! : document.body;
    if (target instanceof HTMLElement) target.focus();
    const event = new ClipboardEvent('paste', { clipboardData: data, bubbles: true, cancelable: true });
    target.dispatchEvent(event);
    return event.defaultPrevented;
  }, { selector, files, text });
}

test('a pasted image becomes an attachment, and is shown only when the reader asks', async () => {
  const png = makePng(40, 30);
  const h = await open();
  await goto(h, `${origin}/`);
  await h.page.fill('#text', 'screenshot attached');
  const image = { name: 'image.png', type: 'image/png', bytes: [...png] };
  // Text on the clipboard pastes as text, and the password field never attaches.
  assert.equal(await pasteInto(h.page, '#text', [image], 'some text'), false);
  await h.page.check('#password-switch');
  assert.equal(await pasteInto(h.page, '#password', [image]), false);
  await h.page.uncheck('#password-switch');
  assert.equal(await h.page.locator('#file-list .nb-file-chip').count(), 0);
  assert.equal(await pasteInto(h.page, '#text', [image]), true);
  assert.equal(await pasteInto(h.page, null, [{ ...image, name: '' }]), true, 'pasting with nothing focused works too');
  assert.deepEqual(await h.page.locator('#file-list .nb-file-chip-name').allTextContents(), ['image.png', 'pasted-image.png']);
  await h.page.click('#file-list .nb-file-chip:nth-child(2) .nb-chip-x');
  await h.page.click('#create-submit');
  await h.page.waitForSelector('#result', { state: 'visible', timeout: 60_000 });
  const share = `${await h.page.textContent('#share-server')}${await h.page.textContent('#share-key')}`;
  await h.check();
  await h.context.close();

  const r = await open({ noFileSystemAccess: true });
  await goto(r, share);
  await r.page.waitForSelector('#view-file-card', { state: 'visible', timeout: 60_000 });
  const calls = r.apiCalls.length;
  assert.equal(await r.page.getAttribute('#image-show', 'aria-expanded'), 'false');
  assert.equal(await r.page.locator('#image-preview img').count(), 0, 'nothing is decoded before the reader asks');
  await r.page.click('#image-show');
  await r.page.waitForFunction(() => (document.querySelector('#image-preview img') as HTMLImageElement | null)?.complete);
  const shown = await r.page.evaluate(async () => {
    const img = document.querySelector('#image-preview img') as HTMLImageElement;
    // Once shown, its address is revoked: loading it again fails.
    const still = await new Promise<boolean>((resolve) => {
      const again = new Image();
      again.onload = () => resolve(true);
      again.onerror = () => resolve(false);
      again.src = img.src;
    });
    return { width: img.naturalWidth, height: img.naturalHeight, src: img.src.slice(0, 5), still, alt: img.alt };
  });
  assert.deepEqual(shown, { width: 40, height: 30, src: 'blob:', still: false, alt: 'Preview of image.png' });
  assert.equal(r.apiCalls.length, calls, 'showing the image fetches nothing');
  assert.equal(await r.page.getAttribute('#image-show', 'aria-expanded'), 'true');
  await r.page.click('#image-show');
  assert.equal(await r.page.locator('#image-preview img').count(), 0, 'hiding removes the image');
  await r.page.click('#image-show');
  await r.page.waitForSelector('#image-preview img');
  const [download] = await Promise.all([r.page.waitForEvent('download'), r.page.click('#save-file')]);
  assert.ok((await readFile(await download.path())).equals(png), 'the saved file is the original image');
  await r.page.click('#view-clone');
  await r.page.waitForSelector('#create:not([hidden])');
  assert.equal(await r.page.locator('#image-preview img').count(), 0, 'cloning removes the image from the page');
  assert.deepEqual(await r.page.locator('#file-list .nb-file-chip-name').allTextContents(), ['image.png']);
  await r.check(/^console error: Failed to load resource: net::ERR_FILE_NOT_FOUND$/); // the revoked-address probe above
  await r.context.close();
});

test('files that only claim to be images are never shown', async (t) => {
  // In combined mode, page and asset requests share the API's rate-limit
  // buckets. Give this multi-paste scenario its own budget, as other
  // read-heavy browser scenarios do.
  await restartAPI();
  t.after(() => restartAPI());
  const svg = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><script>alert(2)</script></svg>');
  const huge = makePng(1, 1);
  huge.writeUInt32BE(20_000, 16); // the header claims 20000 x 1 pixels
  const cases = [
    { name: 'disguised.png', mimeType: 'image/png', buffer: svg, offered: true },
    { name: 'html.jpg', mimeType: 'image/jpeg', buffer: Buffer.from('<!doctype html><script>alert(1)</script>'), offered: true },
    { name: 'huge.png', mimeType: 'image/png', buffer: huge, offered: true },
    { name: 'drawing.svg', mimeType: 'image/svg+xml', buffer: svg, offered: false },
    { name: 'real.png', mimeType: 'application/octet-stream', buffer: makePng(2, 2), offered: false },
  ];
  for (const c of cases) {
    const { share } = await createPaste({ text: c.name, file: { name: c.name, mimeType: c.mimeType, buffer: c.buffer } });
    const r = await open({ noFileSystemAccess: true });
    await goto(r, share);
    await r.page.waitForSelector('#view-file-card', { state: 'visible', timeout: 60_000 });
    assert.equal(await r.page.isVisible('#image-show'), c.offered, `${c.name}: offered`);
    if (c.offered) {
      await r.page.click('#image-show');
      await r.page.waitForSelector('#image-note', { state: 'visible' });
      assert.match(await r.page.textContent('#image-note') ?? '', /can’t be shown as an image/, c.name);
      assert.equal(await r.page.isVisible('#image-show'), false, `${c.name}: no second try`);
    }
    assert.equal(await r.page.locator('#image-preview img').count(), 0, `${c.name}: never shown`);
    const [download] = await Promise.all([r.page.waitForEvent('download'), r.page.click('#save-file')]);
    assert.ok((await readFile(await download.path())).equals(c.buffer), `${c.name}: still saves`);
    await r.check();
    await r.context.close();
  }
});

test('text attachment previews are explicit, inert, bounded, hideable and cleared on clone', async (t) => {
  // Read-heavy: its own rate-limit budget, like the other extra scenarios.
  await restartAPI();
  t.after(() => restartAPI());
  const text = '<img src="https://example.com/never" onerror="alert(1)">\n<script>alert(2)</script>\n[link](javascript:alert(3))\n![image](https://example.com/image)\n{"__proto__":{"polluted":true}}\nHidden: \u202E';
  for (const name of ['notes.txt', 'notes.md', 'data.json', 'data.csv']) {
    const content = Buffer.from(text);
    const { share } = await createPaste({ file: { name, mimeType: 'application/octet-stream', buffer: content } });
    const h = await open({ noFileSystemAccess: true });
    let dialogs = 0; h.page.on('dialog', (dialog) => { dialogs++; void dialog.dismiss(); });
    await goto(h, share);
    await h.page.waitForSelector('#view-file-card:not([hidden])');
    assert.equal(await h.page.locator('#document-preview').textContent(), '');
    assert.equal(await h.page.isVisible('#document-preview'), false);
    assert.equal(await h.page.textContent('#image-show span'), 'Show preview');
    await h.page.click('#image-show');
    await h.page.waitForSelector('#document-preview:not([hidden])');
    assert.equal(await h.page.textContent('#document-preview pre'), text);
    assert.match(await h.page.textContent('#document-preview') ?? '', /invisible or direction-changing/);
    assert.equal(await h.page.locator('#document-preview *').evaluateAll((items) => items.filter((e) => !['P', 'PRE'].includes(e.tagName)).length), 0, 'only a caption, a warning and plain text');
    assert.equal(dialogs, 0);
    await h.page.click('#image-show');
    assert.equal(await h.page.textContent('#document-preview'), '');
    await h.page.click('#image-show');
    await h.page.waitForSelector('#document-preview:not([hidden])');
    await h.page.click('#view-clone');
    await h.page.waitForSelector('#create:not([hidden])');
    assert.equal(await h.page.textContent('#document-preview'), '', 'no plaintext preview remains when cloning');
    await h.check(); await h.context.close();
  }
  const { share } = await createPaste({ file: { name: 'large.txt', mimeType: 'text/plain', buffer: Buffer.from('x'.repeat(110_000)) } });
  const h = await open(); await goto(h, share);
  await h.page.waitForSelector('#view-file-card:not([hidden])'); await h.page.click('#image-show');
  await h.page.waitForSelector('#document-preview pre');
  assert.equal((await h.page.textContent('#document-preview pre'))!.length, 100_000);
  assert.match(await h.page.textContent('#document-preview') ?? '', /limited/);
  await h.check(); await h.context.close();
});

test('text that is not clean UTF-8, or too large, is not previewed and still saves', async (t) => {
  // Read-heavy: its own rate-limit budget, like the other extra scenarios.
  await restartAPI();
  t.after(() => restartAPI());
  const cases = [
    { name: 'binary.txt', mimeType: 'text/plain', buffer: Buffer.from([0, 255, 1]), offered: true },
    { name: 'escape.txt', mimeType: 'text/plain', buffer: Buffer.from([0x61, 0x1b, 0x5b, 0x33, 0x31, 0x6d]), offered: true },
    { name: 'latin1.txt', mimeType: 'text/plain', buffer: Buffer.from([0x63, 0x61, 0x66, 0xe9]), offered: true },
    { name: 'oversize.txt', mimeType: 'text/plain', buffer: Buffer.alloc(1024 * 1024 + 1, 65), offered: false },
    { name: 'document.pdf', mimeType: 'application/pdf', buffer: Buffer.from('%PDF-1.7\n'), offered: false },
    { name: 'page.html', mimeType: 'text/html', buffer: Buffer.from('<script>alert(1)</script>'), offered: false },
  ];
  for (const item of cases) {
    const { share } = await createPaste({ file: { name: item.name, mimeType: item.mimeType, buffer: item.buffer } });
    const h = await open({ noFileSystemAccess: true });
    await goto(h, share); await h.page.waitForSelector('#view-file-card:not([hidden])');
    assert.equal(await h.page.isVisible('#image-show'), item.offered, `${item.name}: offered`);
    if (item.offered) {
      await h.page.click('#image-show');
      await h.page.waitForSelector('#image-note:not([hidden])');
      assert.match(await h.page.textContent('#image-note') ?? '', /shown as text/, item.name);
    }
    assert.equal(await h.page.locator('#document-preview pre').count(), 0, `${item.name}: nothing shown`);
    const [download] = await Promise.all([h.page.waitForEvent('download'), h.page.click('#save-file')]);
    assert.deepEqual(await readFile(await download.path()), item.buffer, `${item.name}: still saves`);
    await h.check(); await h.context.close();
  }
});

test('tampered attachment data never reaches the text preview', async (t) => {
  // Read-heavy: its own rate-limit budget, like the other extra scenarios.
  await restartAPI();
  t.after(() => restartAPI());
  // Five encrypted frames; only the last is altered, so the first four would
  // decrypt fine. Nothing may be shown until the whole attachment verifies:
  // a paste of up to 64 MiB is verified completely before anything appears.
  const { share } = await createPaste({ file: { name: 'data.txt', mimeType: 'text/plain', buffer: Buffer.from('verified line\n'.repeat(22_000)) } });
  const h = await open();
  await h.page.route('**/api/v1/pastes/*', async (route) => {
    const response = await route.fetch(); const body = await response.body(); body[body.length - 1]! ^= 1;
    await route.fulfill({ response, body });
  });
  await goto(h, share); await h.page.waitForSelector('#problem', { state: 'visible' });
  assert.equal(await h.page.textContent('#problem-title'), 'This paste is damaged');
  assert.equal(await h.page.isVisible('#view-content'), false);
  assert.equal(await h.page.isVisible('#view-file-card'), false);
  assert.equal(await h.page.textContent('#document-preview'), '');
  await h.check(); await h.context.close();
});

test('previews read the verified copy in memory, never a saved file that changed on disk', async (t) => {
  // Read-heavy: its own rate-limit budget, like the other extra scenarios.
  await restartAPI();
  t.after(() => restartAPI());
  const original = 'verified content\n';
  const { share } = await createPaste({ file: { name: 'notes.txt', mimeType: 'text/plain', buffer: Buffer.from(original) } });
  const h = await open();
  // A save location whose file is different when read back, as if another
  // program changed it after saving.
  await h.page.addInitScript(() => {
    Object.defineProperty(window, 'showSaveFilePicker', {
      value: async () => ({
        createWritable: async () => ({ write: async () => {}, close: async () => {}, abort: async () => {} }),
        getFile: async () => new File(['CHANGED ON DISK'], 'notes.txt', { type: 'text/plain' }),
      }),
    });
  });
  await goto(h, share); await h.page.waitForSelector('#view-file-card:not([hidden])');
  await h.page.click('#save-file');
  await h.page.waitForSelector('#file-saved:not([hidden])');
  await h.page.click('#image-show');
  await h.page.waitForSelector('#document-preview pre');
  assert.equal(await h.page.textContent('#document-preview pre'), original);
  await h.check(); await h.context.close();
});

test('a preview still loading when the page clears it never appears afterwards', async (t) => {
  // Read-heavy: its own rate-limit budget, like the other extra scenarios.
  await restartAPI();
  t.after(() => restartAPI());
  for (const [name, mimeType, buffer] of [['notes.txt', 'text/plain', Buffer.from('late text')], ['pixel.png', 'image/png', makePng(2, 2)]] as const) {
    const { share } = await createPaste({ file: { name, mimeType, buffer } });
    const h = await open();
    // Hold the attachment's bytes until the test lets them through.
    await h.page.addInitScript(() => {
      const original = Blob.prototype.arrayBuffer;
      const w = window as unknown as { __release: () => void; __held: number };
      let release: () => void = () => {};
      const gate = new Promise<void>((resolve) => { release = resolve; });
      w.__held = 0;
      w.__release = release;
      Blob.prototype.arrayBuffer = async function (this: Blob) { w.__held++; await gate; return original.call(this); };
    });
    await goto(h, share); await h.page.waitForSelector('#view-file-card:not([hidden])');
    await h.page.click('#image-show');
    await h.page.waitForFunction(() => (window as unknown as { __held: number }).__held > 0);
    await h.page.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pagehide')));
    await h.page.evaluate(() => (window as unknown as { __release: () => void }).__release());
    await h.page.waitForSelector('#image-show:enabled');
    assert.equal(await h.page.locator('#document-preview pre, #image-preview img').count(), 0, `${name}: nothing reappears`);
    assert.equal(await h.page.textContent('#document-preview'), '');
    assert.equal(await h.page.getAttribute('#image-show', 'aria-expanded'), 'false');
    await h.check(); await h.context.close();
  }
});

test('a page restored after leaving keeps its text but says the wiped attachment is gone', async (t) => {
  // Read-heavy: its own rate-limit budget, like the other extra scenarios.
  await restartAPI();
  t.after(() => restartAPI());
  const { share } = await createPaste({ text: 'still here', file: { name: 'notes.txt', mimeType: 'text/plain', buffer: Buffer.from('secret file') } });
  const h = await open();
  await goto(h, share); await h.page.waitForSelector('#view-file-card:not([hidden])');
  assert.ok(await h.page.isEnabled('#view-clone'));
  // What the browser does when the page goes into, then comes back from, its back/forward cache.
  await h.page.evaluate(() => {
    window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true }));
    window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }));
  });
  await h.page.waitForSelector('#file-error:not([hidden])');
  assert.match((await h.page.textContent('#file-error')) ?? '', /cleared from memory/);
  assert.equal(await h.page.isVisible('#save-file'), false);
  assert.equal(await h.page.isVisible('#image-show'), false);
  assert.ok(await h.page.isDisabled('#view-clone'));
  assert.equal(await viewerText(h.page), 'still here');
  await h.check(); await h.context.close();
});

test('password + file paste: wrong password, retry, verified download', async () => {
  const content = Buffer.alloc(300_000);
  for (let i = 0; i < content.length; i++) content[i] = (i * 31 + 7) & 0xff;
  const { share } = await createPaste({
    text: 'see attachment',
    password: 'hunter2 correct',
    file: { name: 'report.pdf', mimeType: 'application/pdf', buffer: content },
  });

  const h = await open({ noFileSystemAccess: true });
  await goto(h, share);
  await unlock(h.page, 'wrong password');
  await h.page.waitForSelector('#view-password.is-invalid', { timeout: 60_000 });
  await h.page.fill('#view-password', 'hunter2 correct');
  await h.page.click('#gate-password button[type=submit]');
  await h.page.waitForSelector('#view-file-card', { state: 'visible', timeout: 60_000 });
  assert.equal(await viewerText(h.page), 'see attachment');
  assert.equal(await h.page.textContent('#view-filename'), 'report.pdf');
  assert.equal(await h.page.textContent('#view-mime'), 'application/pdf');
  assert.equal(h.apiCalls.length, 1, 'a wrong password does not download the paste again');

  const [download] = await Promise.all([h.page.waitForEvent('download'), h.page.click('#save-file')]);
  assert.equal(download.suggestedFilename(), 'report.pdf');
  const saved = await readFile(await download.path());
  assert.ok(saved.equals(content), 'downloaded file matches the original');
  await h.page.waitForSelector('#file-saved', { state: 'visible' });
  await h.page.click('#view-clone');
  await h.page.waitForSelector('#create:not([hidden])');
  assert.equal(await h.page.inputValue('#text'), 'see attachment');
  assert.equal(await h.page.textContent('#file-list .nb-file-chip-name'), 'report.pdf');
  assert.equal(await h.page.isChecked('#password-switch'), false, 'clones do not reuse the original password');
  assert.equal(await h.page.textContent('#view-filename'), '', 'the opened file details leave the page when cloning');
  assert.equal(await h.page.textContent('#view-mime'), '');
  await h.page.fill('#text', '');
  await h.page.click('#create-submit');
  await h.page.waitForSelector('#result:not([hidden])');
  const clone = `${await h.page.textContent('#share-server')}${await h.page.textContent('#share-key')}`;
  await goto(h, clone);
  await h.page.waitForSelector('#view-file-card:not([hidden])');
  assert.ok(await h.page.isDisabled('#view-raw'), 'file-only pastes have no raw text');
  assert.ok(await h.page.isDisabled('#text-download'), 'file-only pastes use Save file');
  const [clonedDownload] = await Promise.all([h.page.waitForEvent('download'), h.page.click('#save-file')]);
  assert.deepEqual(await readFile(await clonedDownload.path()), content);
  await h.check();
  await h.context.close();
});

test('burn after reading: leaving while it is still opening clears it too', async () => {
  const { share } = await createPaste({ text: 'leave me unread', burn: true });
  const h = await open();
  let release!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  let requested!: () => void;
  const seen = new Promise<void>((resolve) => { requested = resolve; });
  // Hold the paste's download (an open-limited paste is read from /read)
  // until the reader has left the page.
  await h.page.route('**/api/v1/pastes/*/read', async (route) => {
    requested();
    await held;
    await route.continue();
  });
  await goto(h, share);
  await h.page.waitForSelector('#gate-burn', { state: 'visible' });
  await h.page.click('#burn-open');
  await Promise.race([seen, new Promise((_, reject) => setTimeout(() => reject(new Error('the paste was never requested')), 15_000))]);
  await h.page.evaluate(() => {
    window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true }));
    window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }));
  });
  release();
  await h.page.waitForSelector('#problem', { state: 'visible' });
  // The download finishes after the page was left: nothing may appear.
  await h.page.waitForTimeout(1500);
  assert.match((await h.page.textContent('#problem-title')) ?? '', /cleared/);
  assert.equal(await h.page.isVisible('#view-text-card'), false);
  assert.ok(!((await h.page.content()).includes('leave me unread')), 'the text never reached the page');
  await h.page.unroute('**/api/v1/pastes/*/read');
  await h.check();
  await h.context.close();
});

test('burn after reading: warning before fetching, then gone', async () => {
  const { share } = await createPaste({ text: 'read me once', burn: true });
  assert.match(share, new RegExp(`#${KEY}\\.b$`));

  const h = await open();
  await goto(h, share);
  await h.page.waitForSelector('#gate-burn', { state: 'visible' });
  assert.deepEqual(h.apiCalls, [], 'nothing is fetched before the reader confirms');
  await h.page.click('#burn-open');
  await h.page.waitForSelector('#view-text-card', { state: 'visible' });
  assert.equal(await viewerText(h.page), 'read me once');
  assert.equal(await h.page.getAttribute('#view-email', 'href'), null, 'exhausted links cannot be emailed');
  assert.ok(await h.page.isDisabled('#view-qr'));
  assert.ok(await h.page.isVisible('#burned-note'), 'the reader is told the paste is gone');
  // Leaving clears it: the back/forward cache cannot bring it back.
  await h.page.evaluate(() => {
    window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true }));
    window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }));
  });
  await h.page.waitForSelector('#problem', { state: 'visible' });
  assert.match((await h.page.textContent('#problem-title')) ?? '', /cleared/);
  assert.equal(await h.page.locator('#view-text').count(), 0, 'the text left the page');
  assert.ok(!((await h.page.content()).includes('read me once')));
  await h.check();
  await h.context.close();

  const again = await open();
  await goto(again, share);
  await again.page.click('#burn-open');
  await again.page.waitForSelector('#problem', { state: 'visible' });
  assert.match((await again.page.textContent('#problem-title')) ?? '', /doesn’t exist/);
  await again.check(/status of 404/);
  await again.context.close();
});

test('custom burn limit allows three password-authorized opens and then deletes the paste', async (t) => {
  // Isolate this extra read-heavy scenario's budget; production rate limits
  // stay enabled, and the original tests keep their own request budget.
  await restartAPI();
  t.after(() => restartAPI());
  const { share } = await createPaste({ text: 'three authorized opens', burn: true, maxReads: 3, password: 'custom burn password' });
  for (const remaining of [2, 1, 0]) {
    const h = await open();
    await goto(h, share);
    await h.page.waitForSelector('#gate-burn:not([hidden])');
    assert.deepEqual(h.apiCalls, [], 'viewing the confirmation does not use an open');
    await h.page.click('#burn-open');
    if (remaining === 2) {
      await unlock(h.page, 'incorrect password');
      await h.page.waitForSelector('#view-password.is-invalid', { timeout: 60_000 });
      await h.page.fill('#view-password', 'custom burn password');
      await h.page.click('#gate-password button[type=submit]');
    } else {
      await unlock(h.page, 'custom burn password');
    }
    await h.page.waitForSelector('#view-text-card:not([hidden])', { timeout: 60_000 });
    assert.equal(await viewerText(h.page), 'three authorized opens');
    assert.equal(await h.page.isVisible('#burned-note'), remaining === 0, 'deletion is announced only after the final open');
    assert.match(await h.page.textContent('#view-chips') ?? '', remaining === 0 ? /Burned/ : new RegExp(`${remaining} opens? left`));
    await h.check(remaining === 2 ? /status of 404/ : undefined);
    await h.context.close();
  }
  const gone = await open();
  await goto(gone, share);
  await gone.page.click('#burn-open');
  await gone.page.waitForSelector('#problem:not([hidden])');
  await gone.check(/status of 404/);
  await gone.context.close();
});

test('the password generator fills a strong password that opens the paste', async () => {
  const h = await open();
  await goto(h, `${origin}/`);
  await h.page.fill('#text', 'generated password paste');
  await h.page.check('#password-switch');
  await h.page.click('#password-generate');
  const password = await h.page.inputValue('#password');
  assert.match(password, /^[A-HJ-NP-Za-km-np-z2-9]{20}$/);
  assert.equal(await h.page.getAttribute('#password', 'type'), 'text', 'a generated password is shown so it can be copied');
  await h.page.click('#password-generate');
  assert.notEqual(await h.page.inputValue('#password'), password, 'each click makes a new one');
  const generated = await h.page.inputValue('#password');
  await h.page.click('#create-submit');
  await h.page.waitForSelector('#result', { state: 'visible', timeout: 60_000 });
  assert.equal(await h.page.inputValue('#password'), '', 'the password is cleared once the paste is created');
  assert.equal(await h.page.getAttribute('#password', 'type'), 'password', 'and the field hides what is typed again');
  assert.equal(await h.page.getAttribute('#password-reveal', 'aria-pressed'), 'false');
  const share = `${await h.page.textContent('#share-server')}${await h.page.textContent('#share-key')}`;
  for (const s of h.sent) assert.ok(!(s.body?.toString('latin1') ?? '').includes(generated), 'the password reached the server');
  await h.check();
  await h.context.close();
  const v = await open();
  await goto(v, share);
  await unlock(v.page, generated);
  await v.page.waitForSelector('#view-content:not([hidden])', { timeout: 60_000 });
  assert.equal(await viewerText(v.page), 'generated password paste');
  await v.check();
  await v.context.close();
});

test('the time until deletion counts down on the result and the paste', async () => {
  const h = await open();
  await goto(h, `${origin}/`);
  await h.page.fill('#text', 'countdown');
  await h.page.selectOption('#expiry', '3600');
  await h.page.click('#create-submit');
  await h.page.waitForSelector('#result', { state: 'visible', timeout: 60_000 });
  const first = (await h.page.textContent('#result-expires')) ?? '';
  assert.match(first, / · deleted in (59m [0-5]\d|1h 00m 00)s$/);
  await h.page.waitForFunction((t) => document.getElementById('result-expires')!.textContent !== t, first, { timeout: 5000 });
  const share = `${await h.page.textContent('#share-server')}${await h.page.textContent('#share-key')}`;
  await h.check();
  await h.context.close();
  const v = await open();
  await goto(v, share);
  await v.page.waitForSelector('#view-expires:not([hidden])', { timeout: 60_000 });
  const shown = (await v.page.textContent('#view-expires-text')) ?? '';
  assert.match(shown, /^Deleted from the server in (59m [0-5]\d|1h 00m 00)s$/);
  await v.page.waitForFunction((t) => document.getElementById('view-expires-text')!.textContent !== t, shown, { timeout: 5000 });
  await v.check();
  await v.context.close();
});

test('separate links: one per person, each with its own opens, revocable one by one', async (t) => {
  // Read-heavy: its own rate-limit budget, like the other extra scenarios.
  await restartAPI();
  t.after(() => restartAPI());
  const c = await open();
  await goto(c, `${origin}/`);
  await c.page.fill('#text', 'for three people');
  await c.page.check('#recipients');
  assert.ok(await c.page.isDisabled('#discussion'), 'separate links rule out a discussion');
  await c.page.fill('#recipients-count', '3');
  await c.page.check('#burn');
  await c.page.fill('#burn-reads', '2');
  await c.page.check('#password-switch');
  await c.page.fill('#password', 'three people pw');
  await c.page.click('#create-submit');
  await c.page.waitForSelector('#recipient-links:not([hidden])', { timeout: 60_000 });
  assert.equal(await c.page.isVisible('#share-single'), false, 'no single shared link');
  const links = await c.page.$$eval('#recipient-list .nb-link', (ps) => ps.map((p) => p.textContent ?? ''));
  assert.equal(links.length, 3);
  assert.equal(new Set(links).size, 3);
  const base = links[0]!.split('#')[0]!;
  for (const l of links) assert.match(l, new RegExp(`^${base}#${KEY}\\.b\\.r[A-Za-z0-9_-]{22}$`));
  assert.equal(new Set(links.map((l) => l.split('.r')[0])).size, 1, 'the same key in every link');
  const create = c.sent.find((s) => s.method === 'POST' && s.path === '/api/v1/pastes')!;
  const body = JSON.parse(create.body!.toString('utf8')) as { recipients: { token: string; max_reads: number }[]; burn_token?: string; comment_token?: string };
  assert.equal(body.recipients.length, 3);
  assert.ok(body.recipients.every((r) => /^[A-Za-z0-9_-]{43}$/.test(r.token) && r.max_reads === 2));
  assert.equal(body.burn_token, undefined);
  assert.equal(body.comment_token, undefined);
  for (const l of links) {
    const [key, secret] = l.split('#')[1]!.split('.b.r');
    for (const s of c.sent) {
      const seen = `${s.path} ${JSON.stringify(s.headers)} ${s.body?.toString('latin1') ?? ''}`;
      assert.ok(!seen.includes(key!) && !seen.includes(secret!), 'a link secret reached the server');
    }
  }
  const del = await c.page.inputValue('#delete-link');
  assert.match(del, new RegExp(`/d/${ID}#d\\.${KEY}\\.r$`), 'the delete link says the paste has separate links');
  await c.check();
  await c.context.close();

  const openLink = async (link: string) => {
    const h = await open();
    await goto(h, link);
    await h.page.waitForSelector('#gate-burn', { state: 'visible' });
    assert.equal(await h.page.textContent('#burn-title'), 'This link has a limited number of opens');
    await h.page.click('#burn-open');
    await unlock(h.page, 'three people pw');
    await h.page.waitForSelector('#view-content:not([hidden]), #problem:not([hidden])', { timeout: 60_000 });
    return h;
  };
  // Link 1: its own count.
  const a = await openLink(links[0]!);
  assert.equal(await viewerText(a.page), 'for three people');
  const chips = (await a.page.textContent('#view-chips')) ?? '';
  assert.match(chips, /Your own link/);
  assert.match(chips, /1 open left/);
  assert.ok(await a.page.isVisible('#view-expires'), 'the countdown shows');
  const read = a.sent.find((s) => s.path.endsWith('/read'))!;
  assert.match(read.headers['nullbin-burn-token'] ?? '', /^[A-Za-z0-9_-]{43}$/);
  assert.ok(body.recipients.some((r) => r.token === read.headers['nullbin-burn-token']), 'link 1 sends its own token');
  await a.check();
  await a.context.close();
  // Link 2, once.
  const b = await openLink(links[1]!);
  assert.match((await b.page.textContent('#view-chips')) ?? '', /1 open left/, 'link 2 does not share link 1’s count');
  await b.check();
  await b.context.close();

  // The owner sees each link and revokes link 1.
  const o = await open();
  await goto(o, del);
  await o.page.waitForSelector('#recipients-manage:not([hidden])');
  const states = async () => o.page.$$eval('#recipient-status li', (lis) => lis.map((li) => li.textContent ?? ''));
  assert.deepEqual(await states(), ['Link 1Opened 1 of 2 timesRevoke', 'Link 2Opened 1 of 2 timesRevoke', 'Link 3Opened 0 of 2 timesRevoke']);
  await o.page.click('[aria-label="Revoke link 1"]');
  await o.page.waitForFunction(() => document.querySelector('#recipient-status li')?.textContent?.startsWith('Link 1Revoked'));
  assert.equal(await o.page.locator('[aria-label="Revoke link 1"]').count(), 0);
  await o.check();
  await o.context.close();

  // Link 1 is closed, and its holder is told so (not asked for the
  // password again); link 2 still has its last open.
  const a2 = await openLink(links[0]!);
  assert.equal(await a2.page.textContent('#problem-title'), 'This link no longer works');
  await a2.check(/status of 410/);
  await a2.context.close();
  const b2 = await openLink(links[1]!);
  assert.equal(await viewerText(b2.page), 'for three people');
  assert.match(await b2.page.textContent('#burned-note') ?? '', /This link has now used all its opens/);
  await b2.check();
  await b2.context.close();

  // Without its own secret, the key and password alone open nothing.
  const bare = await open();
  await goto(bare, links[2]!.split('.r')[0]!);
  await bare.page.click('#burn-open');
  await unlock(bare.page, 'three people pw');
  await bare.page.waitForSelector('#view-password-error', { state: 'visible', timeout: 60_000 });
  assert.equal(await bare.page.isVisible('#view-content'), false);
  await bare.check(/status of 404/);
  await bare.context.close();

  // Revoking the last open link deletes the paste.
  const o2 = await open();
  await goto(o2, del);
  await o2.page.waitForSelector('#recipients-manage:not([hidden])');
  assert.deepEqual(await o2.page.$$eval('#recipient-status li', (lis) => lis.map((li) => li.textContent ?? '')), ['Link 1Revoked · opened 1 time', 'Link 2Used up · opened 2 times', 'Link 3Opened 0 of 2 timesRevoke']);
  await o2.page.click('[aria-label="Revoke link 3"]');
  await o2.page.waitForSelector('#delete-done:not([hidden])');
  await o2.check(/status of 404/);
  await o2.context.close();
});

test('separate links without an open limit open any number of times', async (t) => {
  await restartAPI();
  t.after(() => restartAPI());
  const c = await open();
  await goto(c, `${origin}/`);
  await c.page.fill('#text', 'unlimited links');
  await c.page.check('#recipients');
  await c.page.click('#create-submit');
  await c.page.waitForSelector('#recipient-links:not([hidden])', { timeout: 60_000 });
  const links = await c.page.$$eval('#recipient-list .nb-link', (ps) => ps.map((p) => p.textContent ?? ''));
  assert.equal(links.length, 2);
  for (const l of links) assert.match(l, new RegExp(`#${KEY}\\.r[A-Za-z0-9_-]{22}$`));
  await c.check();
  await c.context.close();
  for (let i = 0; i < 3; i++) {
    const h = await open();
    await goto(h, links[i % 2]!);
    await h.page.waitForSelector('#view-content:not([hidden])', { timeout: 60_000 });
    assert.equal(await h.page.isVisible('#gate-burn'), false, 'no burn warning');
    assert.equal(await viewerText(h.page), 'unlimited links');
    const chips = (await h.page.textContent('#view-chips')) ?? '';
    assert.match(chips, /Your own link/);
    assert.doesNotMatch(chips, /left|Burned/);
    assert.equal(await h.page.isVisible('#burned-note'), false);
    await h.page.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true })));
    assert.equal(await h.page.textContent('#view-content'), '', 'a separate link is not restored even without an open limit');
    await h.check();
    await h.context.close();
  }
});

test('Null Chat: create, invite once, chat, reply, react, edit, unsend, remove, self-destruct', async (t) => {
  await restartAPI();
  t.after(() => restartAPI());
  const texts = (h: Harness) => h.page.$$eval('#room-messages .nb-m-text .nb-m-words', (ps) => ps.map((p) => p.textContent ?? ''));
  const waitText = (h: Harness, text: string) =>
    h.page.waitForFunction((x) => [...document.querySelectorAll('#room-messages .nb-m-text .nb-m-words')].some((p) => p.textContent === x), text, { timeout: 30_000 });
  const say = async (h: Harness, text: string) => {
    await h.page.fill('#room-text', text);
    await h.page.press('#room-text', 'Enter');
    await waitText(h, text);
  };
  const invite = async (h: Harness, who: string) => {
    await h.page.click('#room-invite-open');
    await h.page.fill('#room-invite-label', who);
    await h.page.click('#room-invite-create');
    await h.page.waitForSelector('#room-invite-result:not([hidden])');
    const link = (await h.page.textContent('#room-invite-link')) ?? '';
    await h.page.click('#room-invite-close');
    return link;
  };
  const join = async (link: string, name: string) => {
    const h = await open();
    await goto(h, link);
    await h.page.waitForSelector('#room-join:not([hidden])');
    assert.ok(!h.page.url().includes('#'), 'the key left the address bar');
    await h.page.fill('#room-join-name', name);
    await h.page.click('#room-join-submit');
    await h.page.waitForSelector('#room-chat:not([hidden])');
    return h;
  };

  // Ada creates the room from the home page tab.
  const a = await open();
  await goto(a, `${origin}/`);
  await a.page.click('.nb-nav [data-nav="chat"]');
  // The paste form fades out, then the room form fades in.
  await a.page.waitForSelector('#room-create-form', { state: 'visible' });
  assert.equal(await a.page.isVisible('#create-form'), false);
  await a.page.click('#room-create-submit');
  await a.page.waitForSelector('#room-create-error:not([hidden])');
  await a.page.fill('#room-you', 'Ada');
  await a.page.fill('#room-name', 'Weekend plans');
  await a.page.click('#room-create-submit');
  await a.page.waitForURL(new RegExp(`/r/${ID}$`));
  await a.page.waitForSelector('#room-chat:not([hidden])');
  await a.page.waitForFunction(() => document.getElementById('room-title')?.textContent === 'Weekend plans');
  await a.page.waitForFunction(() => /^Self-destructs in (23h|1d)/.test(document.getElementById('room-expires')?.textContent ?? ''));
  const link = await invite(a, 'Bob');
  assert.match(link, new RegExp(`/r/${ID}#${KEY}\\.i${KEY}\\.c${KEY}\\.s${KEY}\\.n1$`));

  // Bob joins, once.
  const b = await join(link, 'Bob');
  const again = await open();
  await goto(again, link);
  await again.page.fill('#room-join-name', 'Eve');
  await again.page.click('#room-join-submit');
  await again.page.waitForSelector('#problem:not([hidden])');
  assert.equal(await again.page.textContent('#problem-title'), 'This invite was already used or revoked');
  await again.check(/status of 410/);
  await again.context.close();

  // Chat both ways, once keys have reached each other.
  await a.page.waitForFunction(() => [...document.querySelectorAll('.nb-sys')].some((li) => li.textContent === 'Bob joined.'), undefined, { timeout: 30_000 });
  await a.page.waitForFunction(() => document.getElementById('room-member-count')?.textContent === '2 members');
  await say(a, 'Hi Bob <b>not bold</b>');
  await waitText(b, 'Hi Bob <b>not bold</b>');
  assert.equal(await b.page.locator('#room-messages b').count(), 0, 'messages are text, never HTML');
  await b.page.setViewportSize({ width: 390, height: 844 });
  const incomingLayout = await b.page.locator('.nb-m:not(.nb-own) .nb-m-bubble').evaluate((bubble) => {
    const name = bubble.querySelector('.nb-m-name')!.getBoundingClientRect();
    const time = bubble.querySelector('.nb-m-meta')!.getBoundingClientRect();
    const words = bubble.querySelector('.nb-m-words')!.getBoundingClientRect();
    const box = bubble.getBoundingClientRect();
    return { nameBottom: name.bottom, timeTop: time.top, timeBottom: time.bottom, timeRight: time.right, wordsTop: words.top, wordsBottom: words.bottom, bubbleBottom: box.bottom, bubbleRight: box.right, height: box.height };
  });
  assert.ok(incomingLayout.timeTop >= incomingLayout.nameBottom - 1 && incomingLayout.timeTop >= incomingLayout.wordsTop - 1, 'incoming timestamps sit with the text, below the sender name');
  assert.ok(incomingLayout.timeBottom >= incomingLayout.wordsBottom - 2 && incomingLayout.timeBottom <= incomingLayout.bubbleBottom && incomingLayout.bubbleRight - incomingLayout.timeRight <= 16, 'timestamps sit in the bottom corner of the bubble, as in other messengers');
  assert.ok(incomingLayout.height <= 70, 'short incoming messages do not leave an empty timestamp row');
  await b.page.setViewportSize({ width: 1280, height: 800 });
  // Bob replies to Ada's message, from the ⋯ button beside it; the menu
  // opens on its first item and Escape closes it.
  const theirs = '#room-messages .nb-m:not(.nb-own)';
  await b.page.hover(`${theirs} .nb-m-bubble`);
  await b.page.click(`${theirs} .nb-m-more`);
  await b.page.waitForSelector('.nb-menu:not([hidden])');
  assert.equal(await b.page.evaluate(() => document.activeElement?.textContent), 'Reply');
  assert.equal(await b.page.locator('.nb-menu-item', { hasText: 'Edit' }).count(), 0, 'only your own messages can be edited');
  await b.page.keyboard.press('Escape');
  await b.page.waitForSelector('.nb-menu', { state: 'hidden' });
  assert.equal(await b.page.getAttribute(`${theirs} .nb-m-more`, 'aria-expanded'), 'false');
  await b.page.click(`${theirs} .nb-m-more`);
  await b.page.click('.nb-menu-item:has-text("Reply")');
  assert.match((await b.page.textContent('#room-context-title')) ?? '', /^Reply to Ada/);
  await say(b, 'Hi Ada');
  await waitText(a, 'Hi Ada');
  assert.match((await a.page.textContent('#room-messages .nb-m:not(.nb-own) .nb-m-quote')) ?? '', /You.*Hi Bob/);
  // Ada reacts to it from the right-click menu; Bob sees the reaction.
  await a.page.click('#room-messages .nb-m:not(.nb-own) .nb-m-bubble', { button: 'right' });
  await a.page.click('.nb-menu-reacts button >> nth=0');
  await b.page.waitForSelector('#room-messages .nb-own .nb-react', { timeout: 30_000 });
  assert.match((await b.page.getAttribute('#room-messages .nb-own .nb-react', 'aria-label')) ?? '', /1: Ada/);
  // Bob edits his message; Ada sees it marked (edited).
  await b.page.click('#room-messages .nb-own .nb-m-bubble', { button: 'right' });
  await b.page.click('.nb-menu-item:has-text("Edit")');
  assert.equal(await b.page.inputValue('#room-text'), 'Hi Ada');
  await b.page.fill('#room-text', 'Hi Ada, see you Saturday');
  await b.page.press('#room-text', 'Enter');
  await waitText(b, 'Hi Ada, see you Saturday');
  await waitText(a, 'Hi Ada, see you Saturday');
  assert.match((await a.page.textContent('#room-messages .nb-m:not(.nb-own) .nb-m-meta')) ?? '', /\(edited\)/);
  // Bob sends and unsends a message: Ada sees that it was unsent, not its text.
  await say(b, 'oops, wrong room');
  await waitText(a, 'oops, wrong room');
  const lastOwn = '#room-messages .nb-own >> nth=-1';
  await b.page.click(`${lastOwn} >> .nb-m-bubble`, { button: 'right' });
  await b.page.click('.nb-menu-item:has-text("Unsend")');
  assert.equal(await b.page.textContent('.nb-menu-item.nb-armed'), 'Unsend for everyone?', 'unsending asks first');
  await b.page.click('.nb-menu-item.nb-armed'); // at once: a double-click does not confirm
  assert.equal(await b.page.isVisible('.nb-menu-item.nb-armed'), true);
  await b.page.waitForTimeout(600);
  await b.page.click('.nb-menu-item.nb-armed');
  await a.page.waitForFunction(() => [...document.querySelectorAll('.nb-m-gone .nb-m-words')].some((p) => p.textContent === 'This message was unsent.'), undefined, { timeout: 30_000 });
  assert.ok(!(await texts(a)).includes('oops, wrong room'));

  // Both see the same safety code for each other.
  await a.page.click('#room-members-open');
  await a.page.waitForSelector('#room-member-list li');
  const codesA = await a.page.$$eval('#room-member-list .nb-member-detail', (s) => s.map((x) => x.textContent ?? ''));
  await b.page.click('#room-members-open');
  await b.page.waitForSelector('#room-member-list li');
  const codesB = await b.page.$$eval('#room-member-list .nb-member-detail', (s) => s.map((x) => x.textContent ?? ''));
  assert.deepEqual(codesA, codesB);
  assert.equal(codesA.length, 2, 'both members are listed');
  assert.ok(codesA.every((c) => /^(Created the chat · )?Code \d{5} \d{5} \d{5} \d{5} \d{5} \d{5}$/.test(c)), codesA.join(' | '));
  assert.equal(await b.page.locator('#room-member-list .nb-btn-remove').count(), 0, 'only the creator can remove people');
  // Bob compared codes with Ada: he marks her verified, and her name shows a check.
  await b.page.click('#room-member-list .nb-btn-verify');
  await b.page.waitForFunction(() => document.querySelector('#room-member-list .nb-btn-verify')?.textContent === 'Unmark verified');
  assert.match((await b.page.textContent('#room-member-list .nb-member-detail')) ?? '', /^Verified · Created the chat · Code /);
  await b.page.click('#room-members-close');
  await b.page.waitForSelector('#room-messages .nb-m-name .nb-verified');

  // Bob leaves the page and comes back through the back/forward cache: the
  // conversation and keys left the page when he left, and coming back
  // reloads it, rejoining with new messages only.
  await b.page.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true })));
  assert.equal(await b.page.locator('#room-messages li').count(), 0, 'the conversation left the page');
  await Promise.all([
    b.page.waitForEvent('load'),
    b.page.evaluate(() => { setTimeout(() => window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true })), 0); }),
  ]);
  await b.page.waitForSelector('#room-chat:not([hidden])');
  await say(b, 'Back again'); // Ada's members dialog is still open
  await waitText(a, 'Back again');
  assert.ok(!(await texts(b)).includes('Hi Bob <b>not bold</b>'), 'older messages do not come back');

  // Nothing secret ever reached the server: not the room key, not the text.
  const roomKey = link.split('#')[1]!.split('.i')[0]!;
  for (const h of [a, b]) {
    for (const s of h.sent) {
      const seen = `${s.path} ${JSON.stringify(s.headers)} ${s.body?.toString('latin1') ?? ''}`;
      assert.ok(!seen.includes(roomKey), `the room key was sent in ${s.method} ${s.path}`);
      for (const secret of ['Hi Bob', 'Hi Ada', 'Weekend', 'Saturday', 'oops']) assert.ok(!seen.includes(secret), `plaintext was sent in ${s.method} ${s.path}`);
    }
  }
  const posts = [...a.sent, ...b.sent].filter((s) => s.method === 'POST' && s.path.endsWith('/records')).map((s) => s.body!.length);
  assert.ok(posts.length >= 8 && posts.every((n) => n >= 1065), `record sizes ${posts}`);

  // Ada removes Bob (it asks first): his page ends.
  await a.page.click('[aria-label="Remove Bob"]');
  assert.equal(await a.page.textContent('[aria-label="Remove Bob"]'), 'Sure?');
  await a.page.waitForTimeout(600);
  await a.page.click('[aria-label="Remove Bob"]');
  await a.page.waitForFunction(() => [...document.querySelectorAll('#room-member-list .nb-member-detail')].some((s) => s.textContent?.startsWith('Removed · Code ')), undefined, { timeout: 30_000 });
  await a.page.click('#room-members-close');
  await b.page.waitForSelector('#problem:not([hidden])', { timeout: 30_000 });
  assert.match((await b.page.textContent('#problem-title')) ?? '', /removed|ended/);
  assert.equal(await b.page.locator('#room-messages li').count(), 0, 'the conversation left the page');
  await b.check(/status of 404/);
  await b.context.close();

  // Cleo joins; anyone in the room, not only its creator, can self-destruct it.
  const c = await join(await invite(a, 'Cleo'), 'Cleo');
  assert.ok(await c.page.isVisible('#room-destroy'));
  assert.equal(await c.page.isVisible('#room-invite-open'), false, 'only the creator invites');
  await c.page.click('#room-destroy');
  await c.page.waitForSelector('#room-destroy-dialog[open]');
  await c.page.click('#room-destroy-cancel');
  assert.equal(await c.page.isVisible('#room-destroy-dialog'), false, 'cancel keeps the room');
  await c.page.click('#room-destroy');
  await c.page.click('#room-destroy-confirm');
  await c.page.waitForSelector('#problem:not([hidden])');
  assert.equal(await c.page.textContent('#problem-title'), 'Null Chat destroyed');
  assert.equal(await c.page.evaluate(() => sessionStorage.length), 0, 'nothing left in the tab');
  await c.check();
  await c.context.close();
  await a.page.waitForSelector('#problem:not([hidden])', { timeout: 30_000 });
  assert.equal(await a.page.textContent('#problem-title'), 'This Null Chat has ended');
  assert.equal(await a.page.evaluate(() => sessionStorage.length), 0);
  await a.check(/status of 404/);
  await a.context.close();
});

test('Null Chat security options: a password, a member limit, short invites and revoking', async (t) => {
  await restartAPI();
  t.after(() => restartAPI());
  const PASSWORD = 'correct horse battery';
  const waitText = (h: Harness, text: string) =>
    h.page.waitForFunction((x) => [...document.querySelectorAll('#room-messages .nb-m-text .nb-m-words')].some((p) => p.textContent === x), text, { timeout: 30_000 });
  const openInvite = async (h: Harness, who: string) => {
    await h.page.click('#room-invite-open');
    await h.page.fill('#room-invite-label', who);
    await h.page.click('#room-invite-create');
  };
  const invite = async (h: Harness, who: string) => {
    await openInvite(h, who);
    await h.page.waitForSelector('#room-invite-result:not([hidden])');
    const link = (await h.page.textContent('#room-invite-link')) ?? '';
    await h.page.click('#room-invite-close');
    return link;
  };
  const tryJoin = async (link: string, name: string, password: string) => {
    const h = await open();
    await goto(h, link);
    await h.page.waitForSelector('#room-join:not([hidden])');
    await h.page.fill('#room-join-name', name);
    if (password) await h.page.fill('#room-join-password', password);
    await h.page.click('#room-join-submit');
    return h;
  };

  // Ada makes a chat for two, with five-minute invites and a password.
  const a = await open();
  await goto(a, `${origin}/`);
  await a.page.click('.nb-nav [data-nav="chat"]');
  await a.page.waitForSelector('#room-create-form', { state: 'visible' });
  await a.page.fill('#room-you', 'Ada');
  for (const bad of ['1', '21', '2.5', '']) {
    await a.page.fill('#room-max', bad);
    await a.page.click('#room-create-submit');
    await a.page.waitForSelector('#room-max.is-invalid');
  }
  assert.deepEqual(a.apiCalls, [], 'nothing is created with a member limit out of range');
  await a.page.fill('#room-max', '2');
  await a.page.check('#room-password-switch');
  await a.page.fill('#room-password', 'short');
  await a.page.click('#room-create-submit');
  await a.page.waitForSelector('#room-password.is-invalid');
  assert.deepEqual(a.apiCalls, [], 'nothing is created with a too-short password');
  await a.page.fill('#room-password', PASSWORD);
  await a.page.click('#room-create-submit');
  await a.page.waitForURL(new RegExp(`/r/${ID}$`), { timeout: 30_000 });
  await a.page.waitForSelector('#room-chat:not([hidden])');
  // The password never reaches the server, nor the tab's storage.
  for (const s of a.sent) assert.ok(!(s.body?.toString('latin1') ?? '').includes(PASSWORD), `${s.method} ${s.path} carries the password`);
  assert.ok(!(await a.page.evaluate(() => JSON.stringify(sessionStorage))).includes(PASSWORD), 'the password is not stored');

  // An invite made to last five minutes says so and needs the password;
  // revoking it from the same dialog stops the link at once.
  await a.page.click('#room-invite-open');
  await a.page.fill('#room-invite-label', 'Mallory');
  await a.page.selectOption('#room-invite-ttl', '300');
  await a.page.click('#room-invite-create');
  await a.page.waitForSelector('#room-invite-result:not([hidden])');
  assert.equal(await a.page.textContent('#room-invite-ttl-text'), '5 minutes');
  assert.ok(await a.page.isVisible('#room-invite-password-note'));
  const revoked = (await a.page.textContent('#room-invite-link')) ?? '';
  assert.match(revoked, new RegExp(`\\.n1\\.p$`));
  await a.page.click('#room-invite-revoke');
  await a.page.waitForTimeout(600);
  await a.page.click('#room-invite-revoke');
  await a.page.waitForSelector('#room-invite-dialog:not([open])', { state: 'attached' });
  const m = await tryJoin(revoked, 'Mallory', PASSWORD);
  await m.page.waitForSelector('#problem:not([hidden])');
  assert.equal(await m.page.textContent('#problem-title'), 'This invite was already used or revoked');
  await m.check(/status of 410/);
  await m.context.close();

  // A chat for two takes one more invite, and Ada's own tab refuses a third.
  const wrongLink = await invite(a, 'Bob');
  const missingPassword = await tryJoin(wrongLink, 'Bob', '');
  await missingPassword.page.waitForSelector('#room-join-error:not([hidden])');
  assert.equal(missingPassword.sent.filter((request) => request.path.endsWith('/join')).length, 0, 'empty password never consumes the hinted invite');
  await missingPassword.check();
  await missingPassword.context.close();
  await openInvite(a, 'Cleo');
  await a.page.waitForSelector('#room-invite-error:not([hidden])');
  assert.match((await a.page.textContent('#room-invite-error')) ?? '', /allows 2 people/);
  await a.page.click('#room-invite-close');

  // A wrong password: one try. The invite's place closes, and Bob is told.
  const wrong = await tryJoin(wrongLink, 'Bob', 'not the password');
  assert.ok(await wrong.page.isHidden('#room-chat'), 'a password attempt does not open the chat');
  await wrong.page.waitForSelector('#problem:not([hidden])', { timeout: 45_000 });
  assert.equal(await wrong.page.textContent('#problem-title'), 'You weren’t let in');
  await wrong.check(/status of 404/);
  await wrong.context.close();
  await a.page.waitForFunction(() => (document.getElementById('room-messages')?.textContent ?? '').includes('with the wrong password'), undefined, { timeout: 30_000 });

  // The closed place frees the chat's one other place: the right password gets in.
  const b = await tryJoin(await invite(a, 'Bob'), 'Bob', PASSWORD);
  await b.page.waitForSelector('#room-chat:not([hidden])');
  // (Bob's name matches the closed invite's label, so it shows with his code.)
  await a.page.waitForFunction(() => document.getElementById('room-member-count')?.textContent === '2 members', undefined, { timeout: 30_000 });
  await a.page.fill('#room-text', 'Hello Bob');
  await a.page.press('#room-text', 'Enter');
  await waitText(b, 'Hello Bob');
  await b.check();
  await b.context.close();
  await a.check();
  await a.context.close();
});

test('Null Chat pending admission: no chat flash, self-destruct or record flooding, including after reload', async (t) => {
  await restartAPI();
  const a = await open();
  t.after(() => a.context.close());
  await goto(a, `${origin}/chat`);
  await a.page.fill('#room-you', 'Ada');
  await a.page.fill('#room-name', 'Private garden');
  await a.page.check('#room-password-switch');
  await a.page.fill('#room-password', 'correct horse battery');
  await a.page.click('#room-create-submit');
  await a.page.waitForSelector('#room-chat:not([hidden])');
  const roomID = new URL(a.page.url()).pathname.split('/').pop()!;

  for (const width of [1280, 390]) {
    await a.page.click('#room-invite-open');
    await a.page.fill('#room-invite-label', 'Bob');
    await a.page.click('#room-invite-create');
    await a.page.waitForSelector('#room-invite-result:not([hidden])');
    const link = (await a.page.textContent('#room-invite-link'))!;
    await a.page.click('#room-invite-close');

    // Hold the creator's next poll as if their tab had lost its connection.
    // The pending visitor must remain harmless for the entire wait.
    const held = Promise.withResolvers<void>();
    const blocked = Promise.withResolvers<void>();
    t.after(() => held.resolve());
    await a.page.route('**/api/v1/rooms/*/records?*', async (route) => {
      blocked.resolve();
      await held.promise;
      await route.continue();
    });
    await blocked.promise;
    const h = await open();
    t.after(() => h.context.close());
    await h.page.setViewportSize({ width, height: 900 });
    await h.page.addInitScript(() => {
      const w = window as unknown as { __chatRevealed: boolean };
      w.__chatRevealed = false;
      new MutationObserver(() => {
        if (document.getElementById('room-chat')?.getClientRects().length) w.__chatRevealed = true;
      }).observe(document, { childList: true, attributes: true, subtree: true });
    });
    await goto(h, link);
    assert.ok(await h.page.isVisible('#room-join-password'));
    await h.page.fill('#room-join-name', 'Bob');
    await h.page.fill('#room-join-password', 'wrong password');
    await h.page.click('#room-join-submit');
    await h.page.waitForSelector('#room-waiting:not([hidden])');
    await h.page.waitForFunction(() => document.getElementById('room-waiting-status')?.textContent?.startsWith('Waiting for'));
    assert.ok(await h.page.isHidden('#room-chat'));
    assert.ok(await h.page.isHidden('#room-destroy'));
    assert.ok(await h.page.isDisabled('#room-text'));
    assert.ok(await h.page.isDisabled('#room-send'));
    assert.ok(!(await h.page.textContent('#room-waiting'))?.includes('Private garden'));
    assert.ok(await h.page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'waiting screen fits the viewport');
    const pending = await h.page.evaluate(() => {
      for (const value of Object.values(sessionStorage)) {
        const s = JSON.parse(value) as { member?: string; slot?: number; roster?: string | null; chain?: unknown };
        if (s.member) return s;
      }
      throw new Error('no pending session');
    });
    assert.equal(pending.roster, null);
    assert.equal(pending.chain, null);
    const destroys = h.sent.filter((request) => request.method === 'DELETE').length;
    await h.page.evaluate(() => {
      document.getElementById('room-destroy')!.click();
      document.getElementById('room-menu-destroy')!.click();
      document.getElementById('room-destroy-confirm')!.click();
    });
    assert.equal(await h.page.locator('#room-destroy-dialog').evaluate((dialog) => (dialog as HTMLDialogElement).open), false);
    assert.equal(h.sent.filter((request) => request.method === 'DELETE').length, destroys, 'hidden controls cannot attempt pending self-destruct');
    assert.ok(await h.page.isVisible('#room-waiting'));
    assert.notEqual(await h.page.evaluate(() => sessionStorage.length), 0, 'hidden controls preserve the pending session');
    const headers = { 'Nullbin-Member-Token': pending.member! };
    const base = `${apiOrigin}/api/v1/rooms/${roomID}`;
    assert.equal((await h.context.request.delete(base, { headers })).status(), 404, 'server denies self-destruct');
    assert.equal((await h.context.request.post(`${base}/members/${pending.slot}/admit`, { headers: { 'Nullbin-Owner-Token': pending.member! } })).status(), 404, 'pending visitor cannot approve themselves');
    const announcement = h.sent.find((s) => s.method === 'POST' && s.path.endsWith('/records'))!.body!;
    assert.equal((await h.context.request.post(`${base}/records`, { headers: { ...headers, 'Content-Type': 'application/octet-stream' }, data: announcement })).status(), 201, 'lost announcement reply can be retried');
    const changed = Buffer.from(announcement);
    changed[changed.length - 1] = changed[changed.length - 1]! ^ 1;
    assert.equal((await h.context.request.post(`${base}/records`, { headers: { ...headers, 'Content-Type': 'application/octet-stream' }, data: changed })).status(), 403, 'server denies further records');

    assert.equal(await h.page.evaluate(() => (window as unknown as { __chatRevealed: boolean }).__chatRevealed), false, 'chat never appeared before reload');
    await h.page.reload();
    await h.page.waitForSelector('#room-waiting:not([hidden])');
    assert.ok(await h.page.isHidden('#room-chat'), 'reload cannot skip admission');
    held.resolve();
    await a.page.unrouteAll({ behavior: 'wait' });
    await h.page.waitForSelector('#problem:not([hidden])', { timeout: 45000 });
    assert.equal(await h.page.textContent('#problem-title'), 'You weren’t let in');
    assert.equal(await h.page.evaluate(() => (window as unknown as { __chatRevealed: boolean }).__chatRevealed), false, 'chat never appeared, even for one frame');
    assert.equal(await h.page.evaluate(() => sessionStorage.length), 0);
    assert.ok(await a.page.isVisible('#room-chat'), 'failed self-destruct left the real room open');
    await h.check(/status of 404/);
    await h.context.close();
  }
  // A successful admission whose reply is lost must recover across an
  // owner reload, without exposing the chat before the signed admit.
  await a.page.click('#room-invite-open');
  await a.page.fill('#room-invite-label', 'Cleo');
  await a.page.click('#room-invite-create');
  await a.page.waitForSelector('#room-invite-result:not([hidden])');
  const goodLink = (await a.page.textContent('#room-invite-link'))!;
  await a.page.click('#room-invite-close');
  let approvals = 0;
  await a.page.route('**/members/*/admit', async (route) => {
    const response = await route.fetch();
    if (++approvals === 1) await route.fulfill({ status: 503, body: '{"error":"reply lost"}', contentType: 'application/json' });
    else await route.fulfill({ response });
  });
  const good = await open();
  t.after(() => good.context.close());
  await goto(good, goodLink);
  await good.page.fill('#room-join-name', 'Cleo');
  await good.page.fill('#room-join-password', 'correct horse battery');
  const lostReply = a.page.waitForResponse((r) => r.url().endsWith('/admit') && r.status() === 503);
  await good.page.click('#room-join-submit');
  await lostReply;
  assert.ok(await good.page.isHidden('#room-chat'), 'a server promotion alone does not reveal the chat');
  await a.page.reload();
  await good.page.waitForSelector('#room-chat:not([hidden])', { timeout: 45000 });
  assert.ok(approvals >= 2, 'owner retried the same admission after reloading');
  await good.page.fill('#room-text', 'Admission recovered');
  await good.page.press('#room-text', 'Enter');
  await a.page.waitForFunction(() => document.getElementById('room-messages')?.textContent?.includes('Admission recovered'), undefined, { timeout: 30000 });
  await good.check();
  await a.check(/status of 503/);
});

test('the menu: one link per service, the current one marked; phones get a full-page menu', async () => {
  const h = await open();
  await goto(h, `${origin}/chat`);
  // /chat opens the chat form directly, with its link marked.
  await h.page.waitForSelector('#room-create-form', { state: 'visible' });
  assert.equal(await h.page.isVisible('#create-form'), false);
  assert.equal(await h.page.getAttribute('.nb-nav [data-nav="chat"]', 'aria-current'), 'page');
  assert.equal(await h.page.getAttribute('.nb-nav [data-nav="paste"]', 'aria-current'), null);
  // Switching in place changes the address; Back switches back.
  await h.page.click('.nb-nav [data-nav="paste"]');
  await h.page.waitForSelector('#create-form', { state: 'visible' });
  assert.equal(new URL(h.page.url()).pathname, '/');
  assert.equal(await h.page.getAttribute('.nb-nav [data-nav="paste"]', 'aria-current'), 'page');
  await h.page.goBack();
  await h.page.waitForSelector('#room-create-form', { state: 'visible' });
  assert.equal(new URL(h.page.url()).pathname, '/chat');
  // The theme is a bare icon with a name for assistive technology.
  assert.equal(await h.page.textContent('#theme-toggle'), '');
  assert.ok(await h.page.getAttribute('#theme-toggle', 'aria-label'));
  // Phones: the links fold into a menu that covers the page.
  await h.page.setViewportSize({ width: 390, height: 844 });
  assert.equal(await h.page.isVisible('.nb-nav'), false);
  await h.page.click('#nav-menu');
  await h.page.waitForSelector('#nav-overlay[open]');
  assert.equal(await h.page.getAttribute('#nav-menu', 'aria-expanded'), 'true');
  const box = await h.page.locator('#nav-overlay').boundingBox();
  assert.ok(box && box.width >= 390 - 1 && box.height >= 844 - 1, 'the menu covers the page');
  assert.equal(await h.page.getAttribute('#nav-overlay [data-nav="chat"]', 'aria-current'), 'page');
  await h.page.keyboard.press('Escape');
  await h.page.waitForSelector('#nav-overlay:not([open])', { state: 'attached' });
  // (The dialog's close event, which resets this, comes just after.)
  await h.page.waitForSelector('#nav-menu[aria-expanded="false"]');
  // From a page of another kind the links simply lead to each service.
  await h.page.setViewportSize({ width: 1280, height: 800 });
  await goto(h, `${origin}/p/${'0'.repeat(32)}`);
  assert.equal(await h.page.getAttribute('.nb-nav [data-nav="paste"]', 'aria-current'), 'true');
  await h.page.click('.nb-nav [data-nav="chat"]');
  await h.page.waitForURL(`${origin}/chat`);
  await h.page.waitForSelector('#room-create-form', { state: 'visible' });

  // From the post-create result, navbar navigation must leave the document.
  await goto(h, `${origin}/`);
  await h.page.fill('#text', 'navbar result navigation regression');
  await h.page.click('#create-submit');
  await h.page.waitForSelector('#result', { state: 'visible', timeout: 60_000 });
  await h.page.click('.nb-nav [data-nav="chat"]');
  await h.page.waitForURL(`${origin}/chat`);
  await h.page.waitForSelector('#room-create-form', { state: 'visible' });
  assert.equal(await h.page.isVisible('#result'), false);

  // Back from a result reached after an in-place service switch must reload.
  await h.page.click('.nb-nav [data-nav="paste"]');
  await h.page.waitForURL(`${origin}/`);
  await h.page.waitForSelector('#create-form', { state: 'visible' });
  await h.page.fill('#text', 'navbar result back-navigation regression');
  await h.page.click('#create-submit');
  await h.page.waitForSelector('#result', { state: 'visible', timeout: 60_000 });
  await h.page.goBack();
  await h.page.waitForURL(`${origin}/chat`);
  await h.page.waitForSelector('#room-create-form', { state: 'visible' });
  assert.equal(await h.page.isVisible('#result'), false);

  await h.check(/status of 404/);
  await h.context.close();
});

test('Null Chat links that are incomplete, or opened in another tab, explain what to do', async () => {
  const id = '0123456789abcdef0123456789abcdef';
  for (const [url, title] of [
    [`${origin}/r/${id}`, 'This Null Chat isn’t open in this tab'],
    [`${origin}/r/${id}#short`, 'This invite link is incomplete'],
    [`${origin}/r/${id}#${'A'.repeat(43)}`, 'This invite link is incomplete'],
  ] as const) {
    const h = await open();
    await goto(h, url);
    await h.page.waitForSelector('#problem:not([hidden])');
    assert.equal(await h.page.textContent('#problem-title'), title);
    assert.deepEqual(h.apiCalls, []);
    await h.check();
    await h.context.close();
  }
});

test('delete link removes the paste', async () => {
  const { share, del } = await createPaste({ text: 'delete me' });
  const h = await open();
  await goto(h, del);
  assert.ok(await h.page.isVisible('#delete-ask a[href="/"]'), 'deletion has a cancel action');
  const endpoint = `${apiOrigin}/api/v1/pastes/${new URL(del).pathname.split('/').pop()}`;
  await h.page.route(endpoint, (route) => route.fulfill({ status: 503, contentType: 'application/json', headers: { 'Access-Control-Allow-Origin': origin }, body: '{"error":"temporarily unavailable"}' }));
  await h.page.click('#delete-confirm');
  await h.page.waitForSelector('#delete-error:not([hidden])');
  assert.ok(await h.page.isEnabled('#delete-confirm'));
  assert.equal(await h.page.textContent('#delete-confirm span'), 'Delete paste');
  await h.page.unroute(endpoint);
  await h.page.click('#delete-confirm');
  await h.page.waitForSelector('#delete-done', { state: 'visible' });
  assert.ok(!h.page.url().includes('#'), 'token removed from the address bar');
  await h.check(/status of 503/);
  await h.context.close();

  const v = await open();
  await goto(v, share);
  await v.page.waitForSelector('#problem', { state: 'visible' });
  assert.match((await v.page.textContent('#problem-title')) ?? '', /doesn’t exist/);
  await v.check(/status of 404/);
  await v.context.close();
});

test('create form: a discussion rules out burning, and the open count is validated', async () => {
  const h = await open();
  await goto(h, `${origin}/`);
  assert.ok(await h.page.getByRole('switch', { name: 'Comments', exact: true }).isVisible());
  await h.page.check('#password-switch');
  assert.ok(await h.page.isEnabled('#discussion'), 'a password is compatible with discussion');
  assert.ok(await h.page.isEnabled('#burn'), 'a password is compatible with burn after reading');
  assert.equal(await h.page.locator('.nb-option-notes, .nb-option-note').count(), 0, 'settings do not add inline notices');
  await h.page.uncheck('#password-switch');
  await h.page.check('#discussion');
  assert.equal(await h.page.isChecked('#password-switch'), false, 'a discussion does not need a password');
  assert.ok(await h.page.isEnabled('#password-switch'), 'a password stays optional');
  assert.ok(await h.page.isDisabled('#burn'), 'burn after reading unavailable');
  assert.ok(await h.page.isDisabled('#recipients'), 'comments cannot outlive a revoked recipient link');
  assert.equal(await h.page.locator('label:has(#burn)').getAttribute('title'), 'Turn off Comments to enable burn after reading.');
  assert.equal(await h.page.textContent('#burn-help'), 'Turn off Comments to enable burn after reading.');
  await h.page.check('#password-switch');
  await h.page.fill('#text', 'x');
  await h.page.fill('#password', 'short');
  await h.page.click('#create-submit');
  await h.page.waitForSelector('#password.is-invalid');
  assert.equal(await h.page.getAttribute('#password', 'aria-invalid'), 'true');
  assert.deepEqual(h.apiCalls, [], 'nothing is uploaded with a too-short password');
  await h.page.uncheck('#discussion');
  await h.page.check('#burn');
  assert.ok(await h.page.isDisabled('#discussion'), 'no discussion on a burn paste');
  assert.ok(await h.page.isVisible('#burn-reads'));
  assert.equal(await h.page.inputValue('#burn-reads'), '1');
  assert.equal(await h.page.textContent('#burn-label'), 'Burn after opening');
  assert.equal(await h.page.textContent('#burn-reads-unit'), 'open');
  await h.page.fill('#password', 'valid password');
  for (const invalid of ['', '0', '1.5', '1001']) {
    await h.page.fill('#burn-reads', invalid);
    await h.page.click('#create-submit');
    assert.deepEqual(h.apiCalls, [], 'invalid open limits are not uploaded');
  }
  await h.page.fill('#burn-reads', '3');
  assert.equal(await h.page.textContent('#burn-reads-unit'), 'opens');
  assert.equal(await h.page.locator('label:has(#discussion)').getAttribute('title'), 'Disable burning to enable comments.');
  await h.page.uncheck('#burn');
  assert.ok(await h.page.isHidden('#burn-reads'));
  assert.ok(await h.page.isDisabled('#burn-reads'));
  assert.ok(await h.page.isEnabled('#discussion'));
  assert.equal(await h.page.locator('label:has(#discussion)').getAttribute('title'), 'Everyone who can open it can leave encrypted comments.');
  await h.page.check('#recipients');
  assert.ok(await h.page.isDisabled('#discussion'));
  assert.equal(await h.page.locator('label:has(#discussion)').getAttribute('title'), 'Disable separate links to enable comments.');
  await h.page.uncheck('#recipients');
  await h.check();
  await h.context.close();
});

test('discussion without a password: anyone with the link reads and comments, nothing is asked', async () => {
  const { share } = await createPaste({ text: 'Open thread.', discussion: true });
  const h = await open();
  await goto(h, share);
  await h.page.waitForSelector('#view-content:not([hidden])', { timeout: 60_000 });
  assert.ok(await h.page.isHidden('#gate-password'), 'no password prompt');
  await h.page.waitForSelector('#comments:not([hidden])');
  assert.match((await h.page.textContent('#view-chips')) ?? '', /Comments/);
  assert.ok(await h.page.getByRole('heading', { name: 'Comments', exact: true }).isVisible());
  await h.page.fill('#comment-name', 'Sam');
  await h.page.fill('#comment-text', 'Hello from the link alone.');
  await h.page.click('#comment-submit');
  await h.page.waitForSelector('.nb-comment');
  assert.equal(await h.page.textContent('.nb-comment .nb-comment-text'), 'Hello from the link alone.');
  assert.ok(await h.page.locator('.nb-comment-head').getByText('Unverified name', { exact: true }).isVisible());
  // A second reader with the same link sees the comment after decrypting it.
  const h2 = await open();
  await goto(h2, share);
  await h2.page.waitForSelector('.nb-comment', { timeout: 60_000 });
  assert.equal(await h2.page.textContent('.nb-comment .nb-comment-name'), 'Sam');
  // Only the derived comment token reaches the server, never the link key or
  // the comment's plaintext.
  const key = share.split('#')[1]!;
  for (const r of [...h.sent, ...h2.sent]) {
    const seen = `${r.path} ${JSON.stringify(r.headers)} ${r.body ? r.body.toString('latin1') : ''}`;
    assert.ok(!seen.includes(key), `the link key was sent in ${r.method} ${r.path}`);
    assert.ok(!seen.includes('Hello from the link alone.'), `plaintext was sent in ${r.method} ${r.path}`);
  }
  assert.ok(h.sent.some((r) => /^[A-Za-z0-9_-]{43}$/.test(r.headers['nullbin-comment-token'] ?? '')), 'comments use the derived token');
  await h.check();
  await h2.check();
  await h.context.close();
  await h2.context.close();
});

test('discussion: encrypted comments and replies, readable only with the password', async () => {
  const { share } = await createPaste({ text: 'Review this, please.', discussion: true, password: 'team password 1' });

  const a = await open();
  await goto(a, share);
  await unlock(a.page, 'wrong comments password');
  await a.page.waitForSelector('#view-password.is-invalid', { timeout: 60000 });
  assert.ok(await a.page.isHidden('#view-content'));
  assert.ok(await a.page.isHidden('#comments'));
  assert.equal(a.sent.filter((r) => r.path.endsWith('/comments')).length, 0, 'wrong passwords never reach comment access');
  await unlock(a.page, 'team password 1');
  await a.page.waitForSelector('#comments', { state: 'visible', timeout: 60_000 });
  await a.page.waitForSelector('#comments-empty', { state: 'visible' });
  await a.page.click('#comment-submit');
  await a.page.waitForSelector('#comment-error:not([hidden])');
  assert.equal(await a.page.getAttribute('#comment-text', 'aria-invalid'), 'true');
  await a.page.fill('#comment-name', 'Ada');
  await a.page.fill('#comment-text', 'First comment: looks right.');
  assert.equal(await a.page.getAttribute('#comment-text', 'aria-invalid'), 'false');
  assert.ok(await a.page.isHidden('#comment-error'));
  await a.page.click('#comment-submit');
  await a.page.waitForSelector('#comment-list > .nb-comment');
  await a.page.click('#comment-list > .nb-comment .nb-link-btn');
  assert.match((await a.page.textContent('#reply-name')) ?? '', /Ada/);
  await a.page.fill('#comment-text', 'A reply <b>not bold</b>.');
  await a.page.click('#comment-submit');
  await a.page.waitForSelector('.nb-replies .nb-comment');

  // What went over the wire: a token header, never the comment text.
  const posts = a.sent.filter((s) => s.method === 'POST' && s.path.endsWith('/comments'));
  assert.equal(posts.length, 2);
  for (const p of posts) {
    assert.match(p.headers['nullbin-comment-token'] ?? '', new RegExp(`^${KEY}$`));
    const body = p.body?.toString('latin1') ?? '';
    assert.ok(!body.includes('First comment') && !body.includes('not bold') && !body.includes('Ada'), 'comment sent in plaintext');
  }
  const commentsEndpoint = `${apiOrigin}/api/v1/pastes/${new URL(share).pathname.split('/').pop()}/comments`;
  await a.page.route(commentsEndpoint, (route) => route.fulfill({ status: 503, contentType: 'application/json', headers: { 'Access-Control-Allow-Origin': origin }, body: '{"error":"temporarily unavailable"}' }));
  await a.page.click('#comments-refresh');
  await a.page.waitForSelector('#comments-error:not([hidden])');
  assert.equal(await a.page.textContent('#comment-count'), '2', 'failed refresh preserves the thread');
  await a.page.fill('#comment-text', 'Keep my comment draft');
  await a.page.click('#comment-submit');
  await a.page.waitForSelector('#comment-error:not([hidden])');
  assert.equal(await a.page.inputValue('#comment-text'), 'Keep my comment draft');
  assert.equal(await a.page.inputValue('#comment-name'), 'Ada');
  assert.ok(await a.page.isEnabled('#comment-submit'));
  assert.equal(await a.page.textContent('#comment-submit span'), 'Post comment');
  await a.page.unroute(commentsEndpoint);
  await a.page.click('#comments-refresh');
  await a.page.waitForSelector('#comments-error', { state: 'hidden' });
  assert.ok(await a.page.isHidden('#comments-empty'));
  await a.check(/status of 503/);
  await a.context.close();

  // Another reader sees the thread, rendered as text.
  const b = await open({ colorScheme: 'dark' });
  await goto(b, share);
  await unlock(b.page, 'team password 1');
  await b.page.waitForSelector('.nb-replies .nb-comment', { timeout: 60_000 });
  assert.equal(await b.page.textContent('#comment-list > .nb-comment .nb-comment-name'), 'Ada');
  assert.equal(await b.page.textContent('.nb-replies .nb-comment-text'), 'A reply <b>not bold</b>.');
  assert.equal(await b.page.locator('#comment-list b').count(), 0, 'comment HTML is not interpreted');
  assert.equal(await b.page.textContent('#comment-count'), '2');
  await b.check();
  await b.context.close();
});

test('theme toggle and copy buttons work under the CSP', async () => {
  const h = await open({ colorScheme: 'light' });
  await h.context.grantPermissions(['clipboard-write'], { origin });
  // Clipboard reads are deliberately blocked by Permissions-Policy. Observe
  // successful real writes without weakening that policy for this test.
  await h.page.addInitScript(() => {
    const write = navigator.clipboard.writeText.bind(navigator.clipboard);
    Object.defineProperty(navigator.clipboard, 'writeText', { value: async (text: string) => {
      await write(text);
      (window as Window & { __copiedText?: string }).__copiedText = text;
    } });
  });
  await goto(h, `${origin}/`);
  await h.page.click('#theme-toggle');
  assert.equal(await h.page.getAttribute('html', 'data-bs-theme'), 'dark');
  assert.equal(await h.page.getAttribute('#theme-toggle', 'aria-pressed'), 'true');
  await h.page.fill('#text', 'copy test');
  await h.page.keyboard.press('Control+Enter');
  await h.page.waitForSelector('#result', { state: 'visible' });
  await h.page.waitForSelector('#result-copy-status.nb-tone-ok:not([hidden])');
  assert.equal(await h.page.textContent('#result-copy-status'), 'Share link automatically copied to clipboard.');
  const share = `${await h.page.textContent('#share-server')}${await h.page.textContent('#share-key')}`;
  assert.equal(await h.page.evaluate(() => (window as Window & { __copiedText?: string }).__copiedText), share);
  await h.page.waitForFunction(() => document.querySelector('#copy-share span')?.textContent === 'Copy link');
  await h.page.click('#copy-share');
  await h.page.waitForSelector('#toast.show');
  assert.equal(await h.page.textContent('#toast-text'), 'Link copied');
  assert.equal(await h.page.textContent('#copy-share span'), 'Copied');
  assert.equal(await h.page.getAttribute('#copy-share use', 'href'), '#i-check');
  assert.ok(await h.page.locator('#copy-share').evaluate((button) => button === document.activeElement));
  await h.page.click('.nb-details summary');
  await h.page.click('#copy-delete');
  await h.page.waitForSelector('#copy-delete.nb-copied');
  assert.equal(await h.page.textContent('#copy-delete span'), 'Copied');
  assert.equal(await h.page.evaluate(() => (window as Window & { __copiedText?: string }).__copiedText), await h.page.inputValue('#delete-link'));
  await goto(h, share);
  await h.page.waitForSelector('#view-text-card:not([hidden])');
  await h.page.click('#text-copy');
  await h.page.waitForSelector('#text-copy.nb-copied');
  assert.equal(await h.page.textContent('#text-copy span'), 'Copied');
  assert.equal(await h.page.evaluate(() => (window as Window & { __copiedText?: string }).__copiedText), 'copy test');
  // The toggle applies to this page only: a reload follows the system again.
  await h.page.reload();
  await h.page.waitForSelector('#loading', { state: 'hidden' });
  assert.equal(await h.page.getAttribute('html', 'data-bs-theme'), 'light');
  assert.equal(await h.page.evaluate(() => localStorage.getItem('nullbin-theme')), null, 'no theme choice is stored');
  // A change of the system setting is followed while the page is open.
  await h.page.emulateMedia({ colorScheme: 'dark' });
  await h.page.waitForFunction(() => document.documentElement.getAttribute('data-bs-theme') === 'dark');
  await h.check();
  await h.context.close();
});

test('clipboard denial preserves the created paste and offers manual copying', async () => {
  const h = await open();
  await h.page.addInitScript(() => {
    Object.defineProperty(navigator, 'clipboard', { value: {
      writeText: async () => { throw new DOMException('Clipboard denied', 'NotAllowedError'); },
    } });
  });
  await goto(h, `${origin}/`);
  await h.page.fill('#text', 'clipboard fallback');
  await h.page.click('#create-submit');
  await h.page.waitForSelector('#result-copy-status:not([hidden])');
  assert.ok(!(await h.page.getAttribute('#result-copy-status', 'class'))?.includes('nb-tone-ok'));
  assert.equal(await h.page.inputValue('#text'), '');
  assert.equal(await h.page.textContent('#copy-share span'), 'Copy link');
  const share = `${await h.page.textContent('#share-server')}${await h.page.textContent('#share-key')}`;
  await h.page.click('#copy-share');
  await h.page.waitForSelector('#toast.nb-tone-warn.show');
  assert.equal(await h.page.evaluate(() => window.getSelection()?.toString()), share);
  assert.equal(await h.page.getAttribute('#toast use', 'href'), '#i-alert');
  assert.equal(await h.page.textContent('#copy-share span'), 'Copy link');
  await goto(h, share);
  await h.page.waitForSelector('#view-text-card:not([hidden])');
  assert.equal(await viewerText(h.page), 'clipboard fallback');
  await h.page.click('#text-copy');
  await h.page.waitForSelector('#toast.nb-tone-warn.show');
  assert.match(await h.page.textContent('#toast-text') ?? '', /Save document/);
  await h.check();
  await h.context.close();
});

test('creation shows progress, blocks repeat submits, and retains a draft after failure', async () => {
  const h = await open();
  await goto(h, `${origin}/`);
  await h.page.fill('#text', 'keep this draft');
  let posts = 0;
  let release!: () => void;
  const pending = new Promise<void>((resolve) => { release = resolve; });
  await h.page.route(`${apiOrigin}/api/v1/pastes`, async (route) => {
    if (route.request().method() !== 'POST') return route.continue();
    posts++;
    await pending;
    await route.fulfill({ status: 503, contentType: 'application/json', headers: { 'Access-Control-Allow-Origin': origin }, body: '{"error":"temporarily unavailable"}' });
  });
  try {
    await h.page.click('#create-submit');
    await h.page.waitForSelector('#create-form[aria-busy="true"]');
    assert.equal(await h.page.textContent('#create-submit span'), 'Creating…');
    assert.ok(await h.page.isDisabled('#create-submit'));
    await h.page.evaluate(() => (document.getElementById('create-form') as HTMLFormElement).requestSubmit());
    assert.equal(await h.page.inputValue('#text'), 'keep this draft');
  } finally {
    release();
  }
  await h.page.waitForSelector('#error-banner:not([hidden])');
  assert.equal(posts, 1);
  assert.equal(await h.page.inputValue('#text'), 'keep this draft');
  assert.ok(await h.page.isEnabled('#create-submit'));
  assert.equal(await h.page.textContent('#create-submit span'), 'Create');
  assert.equal(await h.page.getAttribute('#create-form', 'aria-busy'), null);
  await h.check(/status of 503/);
  await h.context.close();
});


test('password-protected burn paste survives ID-only access and wrong passwords', async () => {
  const { share } = await createPaste({ text: 'protected once', burn: true, password: 'correct burn password' });
  const id = new URL(share).pathname.split('/').pop()!;
  const stolen = await fetch(`${apiOrigin}/api/v1/pastes/${id}`);
  assert.equal(stolen.status, 404);
  await stolen.body?.cancel();
  const h = await open();
  await goto(h, share);
  await h.page.click('#burn-open');
  await unlock(h.page, 'wrong password');
  await h.page.waitForSelector('#view-password.is-invalid', { timeout: 60_000 });
  await h.page.fill('#view-password', 'correct burn password');
  await h.page.click('#gate-password button[type=submit]');
  await h.page.waitForSelector('#view-text-card', { state: 'visible', timeout: 60_000 });
  assert.equal(await viewerText(h.page), 'protected once');
  const reads = h.sent.filter((r) => r.path.endsWith('/read'));
  assert.equal(reads.length, 2);
  assert.ok(reads.every((r) => r.method === 'POST' && /^[A-Za-z0-9_-]{43}$/.test(r.headers['nullbin-burn-token'] ?? '')));
  assert.notEqual(reads[0]!.headers['nullbin-burn-token'], reads[1]!.headers['nullbin-burn-token']);
  assert.ok(!JSON.stringify(h.sent).includes('correct burn password'));
  await h.check(/status of 404/);
  await h.context.close();
});


test('the create studio keeps its layout across viewport sizes, option states, and input methods', async () => {
  for (const hasTouch of [false, true]) {
    for (const colorScheme of ['light', 'dark'] as const) {
      const h = await open({ colorScheme, hasTouch });
      await goto(h, `${origin}/`);
      for (const width of [320, 360, 390, 414, 479, 480, 600, 767, 768, 844, 991, 992, 1024, 1199, 1200, 1400, 1920]) {
        await h.page.setViewportSize({ width, height: 844 });
        const checkLayout = async (state: string) => {
          const layout = await h.page.evaluate(() => {
            const rect = (selector: string) => {
              const box = document.querySelector(selector)!.getBoundingClientRect();
              return { x: box.x, y: box.y, width: box.width, height: box.height, right: box.right, bottom: box.bottom };
            };
            const controls = [...document.querySelectorAll<HTMLElement>('#create .btn, #create input.form-control, #create select.form-select')]
              .filter((element) => element.getBoundingClientRect().height > 0)
              .map((element) => ({ id: element.id || element.textContent!.trim(), height: element.getBoundingClientRect().height, clipped: element.scrollWidth > element.clientWidth + 1 }));
            const options = [...document.querySelectorAll<HTMLElement>('#create-form .nb-opt')].map((o) => {
              const box = o.getBoundingClientRect();
              return { x: box.x, y: box.y, bottom: box.bottom, right: box.right };
            });
            const fields = [...document.querySelectorAll<HTMLElement>('#create-form .nb-opt-field')]
              .filter((f) => !f.hidden)
              .map((f) => ({ field: f.getBoundingClientRect().y, row: f.previousElementSibling!.getBoundingClientRect().bottom }));
            return {
              overflow: document.documentElement.scrollWidth > innerWidth,
              main: rect('#composer'), side: rect('.nb-toolbar'), actions: rect('#create-form .nb-panel-actions'),
              actionsPad: (() => { const c = getComputedStyle(document.querySelector('#create-form .nb-panel-actions')!); return parseFloat(c.paddingLeft) + parseFloat(c.paddingRight); })(),
              attach: rect('#attach'), submit: rect('#create-submit'), controls, options, fields,
            };
          });
          const label = `${width}px ${colorScheme} ${hasTouch ? 'touch' : 'mouse'}, ${state}`;
          assert.equal(layout.overflow, false, `${label}: page overflows`);
          for (const control of layout.controls) {
            assert.equal(control.clipped, false, `${label}: ${control.id} clips`);
            assert.equal(control.height, width < 768 || hasTouch ? 44 : 36, `${label}: ${control.id} height`);
          }
          if (width >= 992) {
            assert.ok(layout.side.x >= layout.main.right + 19, `${label}: the settings panel sits beside the editor`);
            assert.ok(Math.abs(layout.side.y - layout.main.y) < 1 && Math.abs(layout.side.bottom - layout.main.bottom) < 1, `${label}: the settings panel is exactly as tall as the editor`);
          } else assert.ok(layout.side.y >= layout.main.bottom + 11, `${label}: the settings panel follows the editor`);
          if (width < 768 || width >= 992) {
            // One option per row.
            for (let i = 1; i < layout.options.length; i++) assert.ok(layout.options[i]!.y >= layout.options[i - 1]!.bottom - 1, `${label}: option ${i + 1} has its own row`);
          }
          for (const f of layout.fields) assert.ok(f.field >= f.row + 7, `${label}: an option's field follows its switch`);
          if (width < 768 || width >= 992) {
            assert.ok(layout.submit.y >= layout.attach.bottom + 7, `${label}: Create follows Attach`);
            for (const action of [layout.attach, layout.submit]) assert.ok(Math.abs(action.width - (layout.actions.width - layout.actionsPad)) < 1, `${label}: actions fill their row`);
          } else {
            assert.equal(layout.attach.y, layout.submit.y, `${label}: action row aligns`);
          }
        };
        await checkLayout('default');
        await h.page.check('#burn');
        await h.page.fill('#burn-reads', '1000');
        await h.page.check('#password-switch');
        await checkLayout('burn limit and password');
        await h.page.check('#recipients');
        await h.page.fill('#recipients-count', '20');
        await checkLayout('separate links, burn limit and password');
        await h.page.uncheck('#recipients');
        await h.page.uncheck('#burn');
        await h.page.check('#discussion');
        await checkLayout('discussion and password');
        await h.page.uncheck('#discussion');
        await h.page.uncheck('#password-switch');
      }
      await h.check();
      await h.context.close();
    }
  }
});

test('paste controls stay reachable at phone and desktop widths in both themes', async () => {
  for (const width of [320, 390, 768, 1280, 1920]) {
    for (const colorScheme of ['light', 'dark'] as const) {
      const h = await open({ colorScheme });
      await h.page.setViewportSize({ width, height: 844 });
      await goto(h, `${origin}/`);
      const checkWidth = async () => assert.ok(await h.page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), `horizontal overflow at ${width}px (${colorScheme})`);
      await checkWidth();
      assert.ok(await h.page.isVisible('#create-submit'));
      assert.ok(await h.page.isVisible('#expiry'));
      assert.ok(await h.page.isVisible('#attach'));
      const submit = await h.page.locator('#create-submit').boundingBox();
      const actions = await h.page.locator('#create-form .nb-panel-actions').boundingBox();
      const pad = await h.page.locator('#create-form .nb-panel-actions').evaluate((e) => parseFloat(getComputedStyle(e).paddingRight));
      assert.ok(submit && actions && Math.abs(submit.x + submit.width - actions.x - actions.width + pad) < 2, 'create action aligns to the right of the panel');
      if (width < 768) assert.ok(submit && actions && Math.abs(submit.width - actions.width + 2 * pad) < 2, 'mobile create action fills its row');
      await h.page.waitForFunction(() => document.fonts.check('30px "Damion"', 'Nullbin') && [...document.fonts].some((font) => font.family === 'Damion' && font.status === 'loaded'));
      assert.equal(await h.page.locator('.nb-brand svg, .nb-brand-description').count(), 0);
      await h.page.check('#discussion');
      await h.page.check('#password-switch');
      assert.ok(await h.page.isVisible('#password'));
      assert.ok(await h.page.isDisabled('#burn'));
      const heights = await h.page.locator('#create-submit, #expiry, #password, #password-reveal, #attach, #theme-toggle').evaluateAll((controls) => controls.map((control) => control.getBoundingClientRect().height));
      assert.ok(heights.every((height) => Math.abs(height - heights[0]!) < 1), `controls must share one height at ${width}px (${colorScheme})`);
      if (width < 768) assert.ok(heights[0]! >= 44, 'mobile controls retain touch-friendly sizing');
      await checkWidth();
      await h.page.selectOption('#expiry', '300');
      assert.equal(await h.page.inputValue('#expiry'), '300');
      await h.page.setInputFiles('#file', { name: `${'long-'.repeat(40)}file.txt`, mimeType: 'text/plain', buffer: Buffer.from('file') });
      assert.equal(await h.page.textContent('#attach-label'), 'Add files');
      await checkWidth();
      await h.page.click('#file-list .nb-chip-x');
      assert.equal(await h.page.textContent('#attach-label'), 'Attach files');
      await h.page.uncheck('#discussion');
      await h.page.uncheck('#password-switch');
      await h.page.fill('#text', 'Responsive action layout');
      await h.page.click('#create-submit');
      await h.page.waitForSelector('#result-copy-status:not([hidden])');
      await checkWidth();
      await h.page.click('.nb-details summary');
      const joined = await h.page.locator('#delete-link, #copy-delete').evaluateAll((controls) => controls.map((control) => control.getBoundingClientRect().height));
      assert.ok(joined.every((height) => Math.abs(height - heights[0]!) < 1), 'joined copy controls match the shared control height');
      const copy = await h.page.locator('#copy-share').boundingBox();
      const shareRow = await h.page.locator('.nb-share-row').boundingBox();
      const shareActions = await h.page.locator('.nb-share-actions').boundingBox();
      assert.ok(shareActions && shareRow && Math.abs(shareActions.x + shareActions.width - shareRow.x - shareRow.width) < 2, 'sharing actions align to the right');
      if (width < 768) {
        assert.ok(copy && shareRow && Math.abs(copy.width - shareRow.width) < 2, 'mobile share action fills its row');
        const email = await h.page.locator('#result-email').boundingBox();
        const qr = await h.page.locator('#result-qr').boundingBox();
        assert.ok(email && qr && copy && email.y > copy.y && email.y === qr.y && Math.abs(email.width - qr.width) < 1, 'mobile Email and QR share an equal-width row');
        const next = await h.page.locator('#result > .btn').boundingBox();
        const result = await h.page.locator('#result').boundingBox();
        assert.ok(next && result && Math.abs(next.width - result.width) < 2, 'mobile new-paste action fills its row');
      }
      await h.check();
      await h.context.close();
    }
  }
});

test('paste actions and QR dialog keep consistent rows across viewports and input methods', async () => {
  const { share } = await createPaste({ text: 'Reader toolbar layout' });
  for (const hasTouch of [false, true]) for (const colorScheme of ['light', 'dark'] as const) {
    const h = await open({ hasTouch, colorScheme });
    await goto(h, share);
    await h.page.waitForSelector('#view-content:not([hidden])');
    for (const width of [320, 360, 390, 414, 479, 480, 600, 767, 768, 844, 1024, 1199, 1200, 1400, 1920]) {
      await h.page.setViewportSize({ width, height: hasTouch && width === 844 ? 390 : 844 });
      const buttons = await h.page.locator('.nb-paste-actions > .btn').evaluateAll((items) => items.map((item) => {
        const rect = item.getBoundingClientRect();
        return { x: rect.x, y: rect.y, width: rect.width, height: rect.height, clipped: item.scrollWidth > item.clientWidth + 1 };
      }));
      const columns = width < 768 ? 2 : width < 1200 ? 3 : 6;
      for (let index = 0; index < buttons.length; index++) {
        const button = buttons[index]!;
        assert.equal(button.clipped, false, `${width}px: action ${index} clips`);
        assert.equal(button.height, width < 768 || hasTouch ? 44 : 36);
        if (index % columns) assert.equal(button.y, buttons[index - 1]!.y, `${width}px: incomplete action row`);
        if (width < 1200) assert.ok(Math.abs(button.width - buttons[0]!.width) < 1);
      }
      assert.ok(await h.page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      await h.page.click('#view-qr');
      const dialog = await h.page.locator('#qr-dialog').boundingBox();
      assert.ok(dialog && dialog.x >= 0 && dialog.x + dialog.width <= width, `${width}px: QR fits the viewport`);
      assert.equal(await h.page.textContent('#qr-link'), share);
      await h.page.keyboard.press('Escape');
      await h.page.waitForSelector('#qr-dialog', { state: 'hidden' });
    }
    await h.check();
    await h.context.close();
  }
});

test('large text previews are bounded and downloads preserve the complete text', async () => {
  const text = 'line\n'.repeat(6000);
  // Seed attacker-controlled encrypted content directly. This regression
  // measures the recipient's renderer, independently of textarea input.
  const sodium = await loadSodium();
  const prepared = preparePaste(sodium, { text, file: null, filename: null, mime: null, password: '', discussion: false });
  const created = await fetch(`${apiOrigin}/api/v1/pastes`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ expires_in: 300, burn_after_reading: false, total_size: prepared.totalSize }),
  });
  assert.equal(created.status, 201);
  const { id, upload_token: token } = await created.json() as { id: string; upload_token: string };
  let n = 0;
  for await (const chunk of rechunk(prepared.chunks(), UPLOAD_CHUNK)) { // as the real page does
    const uploaded = await fetch(`${apiOrigin}/api/v1/pastes/${id}/chunks/${n++}`, {
      method: 'PUT', headers: { 'Content-Type': 'application/octet-stream', 'Nullbin-Upload-Token': token },
      body: chunk as Uint8Array<ArrayBuffer>,
    });
    assert.equal(uploaded.status, 204);
  }
  const finalized = await fetch(`${apiOrigin}/api/v1/pastes/${id}/finalize`, { method: 'POST', headers: { 'Nullbin-Upload-Token': token } });
  assert.equal(finalized.status, 200);
  const share = `${origin}/p/${id}#${encodeKeyFragment(sodium, prepared.fragmentKey, false)}`;
  sodium.memzero(prepared.fragmentKey);
  const h = await open();
  await goto(h, share);
  await h.page.waitForSelector('#view-text-card', { state: 'visible' });
  assert.equal(await h.page.locator('#view-text .nb-row').count(), 5000);
  assert.equal(await h.page.locator('#view-text-truncated').isVisible(), true);
  assert.match(await h.page.textContent('#view-text-meta') ?? '', /6[,.]?000 lines/);
  const saved = h.page.waitForEvent('download');
  await h.page.click('#text-download');
  const download = await saved;
  assert.equal(download.suggestedFilename(), 'paste.txt');
  const file = await download.path();
  assert.ok(file);
  assert.equal(await readFile(file, 'utf8'), text);
  await h.check();
  await h.context.close();
});

test('ending a mobile Null Chat clears hidden invite metadata and drafts', async (t) => {
  await restartAPI();
  t.after(() => restartAPI());
  for (const ending of ['pagehide', 'self-destruct', 'popover-unavailable', 'popover-error'] as const) {
    const h = await open({ hasTouch: true });
    t.after(() => h.context.close());
    await h.page.setViewportSize({ width: 390, height: 740 });
    await goto(h, `${origin}/chat`);
    await h.page.fill('#room-you', 'Cleanup tester');
    await h.page.fill('#room-name', 'Private cleanup room');
    await h.page.click('#room-create-submit');
    await h.page.waitForSelector('#room-chat:not([hidden])');
    await h.page.waitForFunction(() => !(document.getElementById('room-text') as HTMLTextAreaElement).disabled);
    await h.page.fill('#room-text', 'Private rendered cleanup message');
    await h.page.click('#room-send');
    await h.page.waitForSelector('#room-messages .nb-m');
    const oldMessage = await h.page.$('#room-messages .nb-m');
    assert.ok(oldMessage);
    const debuggerSession = await h.context.newCDPSession(h.page);
    const oldControl = await debuggerSession.send('Runtime.evaluate', { expression: "document.querySelector('#room-messages .nb-m-more')", objectGroup: 'cleanup-check' });
    assert.ok(oldControl.result.objectId);
    const ownerToken = await h.page.evaluate(() => Object.values(sessionStorage).map((value) => JSON.parse(value) as { owner?: string }).find((value) => value.owner)?.owner);
    assert.ok(ownerToken);
    await h.page.click('#room-invite-open');
    await h.page.fill('#room-invite-label', 'Private invite recipient');
    await h.page.click('#room-invite-create');
    await h.page.waitForSelector('#room-invite-result:not([hidden])');
    assert.equal(await h.page.textContent('#room-invite-who'), 'Private invite recipient');
    await h.page.click('#room-invite-close');
    await h.page.fill('#room-text', 'Unsent private message');
    await h.page.click('#room-invite-open');
    await h.page.fill('#room-invite-label', 'Unsent private invite');
    if (ending !== 'self-destruct') {
      // A reply that arrives after cleanup must not restore dialog text.
      const held = Promise.withResolvers<void>();
      const posted = Promise.withResolvers<void>();
      t.after(() => held.resolve());
      await h.page.route('**/api/v1/rooms/*/records', async (route) => {
        if (route.request().method() !== 'POST') return route.continue();
        posted.resolve();
        await held.promise;
        await route.fulfill({ status: 503, contentType: 'application/json', headers: { 'Access-Control-Allow-Origin': origin }, body: '{"error":"temporarily unavailable"}' });
      });
      await h.page.click('#room-invite-create');
      await posted.promise;
      await h.page.evaluate((ending) => {
        const menu = document.getElementById('room-menu')!;
        if (ending === 'popover-unavailable') Object.defineProperty(menu, 'hidePopover', { value: undefined });
        if (ending === 'popover-error') menu.hidePopover = () => { throw new DOMException('Popover unavailable', 'InvalidStateError'); };
      }, ending);
      await h.page.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true })));
      held.resolve();
      await h.page.waitForFunction(() => document.getElementById('room-invite-form')?.getAttribute('aria-busy') !== 'true');
    } else {
      await h.page.click('#room-invite-close');
      await h.page.click('#room-menu-open');
      await h.page.click('#room-menu-destroy');
      await h.page.click('#room-destroy-confirm');
      await h.page.waitForSelector('#problem:not([hidden])');
    }
    const remaining = await h.page.evaluate(() => ({
      draft: (document.getElementById('room-text') as HTMLTextAreaElement).value,
      label: (document.getElementById('room-invite-label') as HTMLInputElement).value,
      who: document.getElementById('room-invite-who')!.textContent,
      error: document.getElementById('room-invite-error')!.textContent,
      link: document.getElementById('room-invite-link')!.textContent,
      messages: document.getElementById('room-messages')!.textContent,
      announce: document.getElementById('announce')!.textContent,
    }));
    assert.deepEqual(remaining, { draft: '', label: '', who: '', error: '', link: '', messages: '', announce: '' }, `${ending} clears even hidden fields`);
    assert.equal(await oldMessage.evaluate((message) => message.textContent), '', 'even retained detached message nodes lose their plaintext');
    assert.equal(await oldMessage.evaluate((message) => message.querySelectorAll('[title], [aria-label]').length), 0, 'detached labels cannot retain names or quoted messages');
    await oldMessage.dispose();
    const oldListeners = await debuggerSession.send('DOMDebugger.getEventListeners', { objectId: oldControl.result.objectId });
    assert.equal(oldListeners.listeners.filter((listener) => listener.type === 'click').length, 0, 'retained detached message controls cannot keep room callbacks alive');
    for (const expression of ["document.getElementById('room-invite-copy')", "document.getElementById('room-context-cancel')", 'window']) {
      const remote = await debuggerSession.send('Runtime.evaluate', { expression, objectGroup: 'cleanup-check' });
      assert.ok(remote.result.objectId);
      const { listeners } = await debuggerSession.send('DOMDebugger.getEventListeners', { objectId: remote.result.objectId });
      if (expression !== 'window') assert.equal(listeners.filter((listener) => listener.type === 'click').length, 0, 'room-bound callbacks are removed on teardown');
      for (const listener of listeners.filter((listener) => listener.type === 'pageshow')) {
        assert.ok(listener.handler?.objectId);
        const handler = await debuggerSession.send('Runtime.getProperties', { objectId: listener.handler.objectId });
        const scopes = handler.internalProperties?.find((property) => property.name === '[[Scopes]]')?.value?.objectId;
        assert.ok(scopes);
        const entries = await debuggerSession.send('Runtime.getProperties', { objectId: scopes, ownProperties: true });
        for (const entry of entries.result.filter((entry) => entry.value?.description?.startsWith('Closure'))) {
          const bindings = await debuggerSession.send('Runtime.getProperties', { objectId: entry.value!.objectId!, ownProperties: true });
          assert.equal(bindings.result.some((binding) => binding.value?.value === ownerToken), false, 'the surviving restore callback cannot retain an owner token');
        }
      }
    }
    await debuggerSession.send('Runtime.releaseObjectGroup', { objectGroup: 'cleanup-check' });
    await debuggerSession.detach();
    for (const sent of h.sent) {
      const wire = `${sent.path} ${JSON.stringify(sent.headers)} ${sent.body?.toString('latin1') ?? ''}`;
      for (const secret of ['Private cleanup room', 'Private invite recipient', 'Private rendered cleanup message', 'Unsent private message', 'Unsent private invite']) {
        assert.ok(!wire.includes(secret), 'private text never reaches the server');
      }
    }
    await h.check(ending !== 'self-destruct' ? /status of 503/ : undefined);
    await h.context.close();
  }
});

test('mobile Null Chats keep the composer and controls inside the visible viewport', async (t) => {
  await restartAPI();
  t.after(() => restartAPI());
  const h = await open({ hasTouch: true });
  t.after(() => h.context.close());
  await h.page.setViewportSize({ width: 320, height: 740 });
  // Headless Chrome cannot open a real OS keyboard. Model the important
  // case: the visual viewport shrinks and pans but the layout does not.
  await h.page.addInitScript(() => {
    let height: number | null = null;
    let top = 0;
    let scale = 1;
    const viewport = new EventTarget();
    Object.defineProperties(viewport, {
      height: { get: () => height ?? innerHeight },
      offsetTop: { get: () => top },
      scale: { get: () => scale },
    });
    Object.defineProperty(window, 'visualViewport', { value: viewport });
    Object.assign(window, {
      __roomViewport: (nextHeight: number | null, nextTop = 0, nextScale = 1) => {
        height = nextHeight;
        top = nextTop;
        scale = nextScale;
        viewport.dispatchEvent(new Event('resize'));
        viewport.dispatchEvent(new Event('scroll'));
      },
    });
  });
  const viewport = async (height: number | null, top = 0, scale = 1) => {
    await h.page.evaluate(({ height, top, scale }) => {
      (window as unknown as { __roomViewport: (h: number | null, t: number, s: number) => void }).__roomViewport(height, top, scale);
    }, { height, top, scale });
    await h.page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
  };
  const checkLayout = async (top: number, bottom: number) => {
    const result = await h.page.evaluate(() => {
      const rect = (selector: string) => {
        const r = document.querySelector(selector)!.getBoundingClientRect();
        return { top: r.top, bottom: r.bottom, left: r.left, right: r.right, height: r.height, width: r.width };
      };
      const log = document.getElementById('room-messages')!;
      return {
        head: rect('.nb-chat-head'), log: rect('#room-messages'),
        title: rect('#room-title'), tools: rect('.nb-chat-tools'), status: rect('.nb-chat-sub'),
        chips: [...document.querySelectorAll<HTMLElement>('.nb-chat-sub > .nb-chip')].map((chip) => ({
          left: chip.getBoundingClientRect().left, right: chip.getBoundingClientRect().right,
          top: chip.getBoundingClientRect().top, bottom: chip.getBoundingClientRect().bottom,
          clipped: chip.scrollWidth > chip.clientWidth + 1,
        })),
        encryptionVisible: getComputedStyle(document.querySelector('.nb-chat-sub .nb-narrow')!).display !== 'none',
        composer: rect('#room-composer'), send: rect('#room-send'),
        invite: rect('#room-invite-open'), members: rect('#room-members-open'), menu: rect('#room-menu-open'), back: rect('.nb-chat-back'),
        overflow: document.documentElement.scrollWidth > innerWidth,
        scrollable: getComputedStyle(log).overflowY === 'auto',
        fontSize: parseFloat(getComputedStyle(document.getElementById('room-text')!).fontSize),
      };
    });
    assert.equal(result.overflow, false, 'no horizontal page overflow');
    assert.ok(result.title.width >= result.head.width * .38, 'the room name keeps usable space beside navigation and actions');
    assert.ok(result.title.right + 8 <= result.tools.left, 'the title and actions never overlap');
    assert.ok(result.head.height <= (h.page.viewportSize()!.width < 320 ? 128 : 112), `the header stays compact at ${h.page.viewportSize()!.width}px: ${JSON.stringify(result)}`);
    assert.ok(await h.page.isHidden('body > .nb-top'), 'the chat has one header, without the global navigation bar');
    assert.ok(result.head.top <= top + 1, 'the chat header starts at the visible viewport top');
    if (h.page.viewportSize()!.width >= 320) assert.ok(result.head.height <= 98, 'the entire mobile header fits in 98px, with room above its buttons');
    assert.equal(result.encryptionVisible, true, 'encryption is labelled, not an unexplained lock');
    for (const chip of result.chips) {
      assert.equal(chip.clipped, false, 'status text is never clipped');
      assert.ok(chip.left >= result.head.left - 1 && chip.right <= result.head.right + 1, 'status fits the header');
      assert.ok(chip.top >= result.tools.bottom - 1, 'status has its own row below the actions');
    }
    assert.equal(result.scrollable, true, 'only the conversation scrolls');
    assert.ok(result.head.top >= top - 1 && result.log.height > 30, 'header and conversation remain visible');
    assert.ok(result.log.bottom <= result.composer.top + 1, 'messages never sit behind the composer');
    assert.ok(result.composer.bottom <= bottom + 1, 'composer stays above the keyboard');
    assert.ok(result.fontSize >= 16, 'typing does not trigger iOS input zoom');
    for (const control of [result.send, result.invite, result.members, result.menu, result.back]) {
      assert.ok(control.height >= 44 && control.width >= 44, 'chat controls have 44px tap targets');
      assert.ok(control.left >= 0 && control.right <= h.page.viewportSize()!.width, 'controls fit the screen');
    }
  };
  await goto(h, `${origin}/chat`);
  await h.page.fill('#room-you', 'Mobile tester');
  await h.page.fill('#room-name', 'A long chat name that must fit on a narrow phone');
  await h.page.click('#room-create-submit');
  await h.page.waitForSelector('#room-chat:not([hidden])');
  await h.page.waitForFunction(() => !(document.getElementById('room-text') as HTMLTextAreaElement).disabled);
  await viewport(null);
  await checkLayout(0, 740);
  assert.equal(await h.page.getByRole('button', { name: 'Invite someone', exact: true }).count(), 1);
  assert.equal(await h.page.getByRole('button', { name: 'Chat menu', exact: true }).count(), 1);
  assert.ok(await h.page.isHidden('#room-destroy'), 'self-destruct is tucked into the mobile menu');
  await h.page.click('#room-menu-open');
  await h.page.waitForSelector('#room-menu:popover-open');
  await h.page.click('#room-theme-toggle');
  assert.equal(await h.page.getAttribute('html', 'data-bs-theme'), 'dark');
  assert.equal(await h.page.getAttribute('#theme-toggle', 'aria-pressed'), 'true');
  await h.page.click('#room-theme-toggle');
  await h.page.keyboard.press('Escape');
  assert.ok(await h.page.isHidden('#room-menu'));
  assert.equal(await h.page.locator('#room-menu-open').evaluate((button) => document.activeElement === button), true, 'Escape returns focus to the menu trigger');
  await h.page.click('#room-menu-open');
  await h.page.click('#room-menu-destroy');
  await h.page.waitForSelector('#room-destroy-dialog[open]');
  assert.ok(await h.page.isHidden('#room-menu'), 'confirmation replaces the menu');
  await h.page.click('#room-destroy-cancel');
  const screenshotDir = process.env['NB_TEST_SCREENSHOTS_DIR'];
  const capture = async (name: string) => {
    if (!screenshotDir) return;
    await mkdir(screenshotDir, { recursive: true });
    await h.page.screenshot({ path: path.join(screenshotDir, `${name}.png`) });
  };
  await capture('chat-320-light');
  for (const width of [280, 360, 390, 430, 600, 767, 768, 844, 1024]) {
    await h.page.setViewportSize({ width, height: 740 });
    await viewport(null);
    await checkLayout(0, 740);
    if (width === 280) await capture('chat-280-light');
  }
  await h.page.setViewportSize({ width: 320, height: 740 });
  await viewport(null);
  await h.page.evaluate(() => { document.getElementById('room-member-count')!.textContent = '20 members'; });
  await checkLayout(0, 740);
  await h.page.evaluate(() => { document.getElementById('room-member-count')!.textContent = '1 member'; });
  await h.page.setViewportSize({ width: 390, height: 740 });
  await viewport(null);
  await capture('chat-390-light');
  await h.page.emulateMedia({ colorScheme: 'dark' });
  await capture('chat-390-dark');
  await h.page.emulateMedia({ colorScheme: 'light' });
  await h.page.setViewportSize({ width: 1280, height: 800 });
  await viewport(null);
  assert.ok(await h.page.isVisible('body > .nb-top'), 'desktop keeps the site navigation');
  assert.ok(await h.page.isVisible('#room-destroy'), 'desktop keeps its labelled action');
  assert.ok(await h.page.isHidden('#room-menu-open'));
  await capture('chat-desktop');
  await h.page.setViewportSize({ width: 390, height: 740 });
  await h.page.fill('#room-text', 'Mobile keyboard message');
  await viewport(350, 110);
  await checkLayout(110, 460);
  assert.ok(await h.page.isHidden('body > .nb-top'), 'site navigation gives the keyboard more room');
  await capture('chat-keyboard');
  await h.page.click('#room-send');
  await h.page.waitForFunction(() => document.getElementById('room-messages')?.textContent?.includes('Mobile keyboard message'));
  await checkLayout(110, 460);
  // A multiline draft has a bounded height, even above a short keyboard viewport.
  await h.page.fill('#room-text', 'draft line\n'.repeat(30));
  await viewport(310, 70);
  await checkLayout(70, 380);
  await h.page.fill('#room-text', '');
  await viewport(null);
  assert.ok(await h.page.locator('.nb-m-text').first().evaluate((text) => parseFloat(getComputedStyle(text).fontSize) >= 16), 'messages stay readable on a phone');
  await h.page.locator('.nb-m.nb-own .nb-m-bubble').first().click({ button: 'right' });
  await h.page.waitForSelector('.nb-menu:not([hidden])');
  for (const width of [280, 390]) {
    await h.page.setViewportSize({ width, height: 740 });
    await viewport(null);
    await h.page.locator('.nb-m.nb-own .nb-m-bubble').first().click({ button: 'right' });
    const controls = await h.page.locator('.nb-menu button').evaluateAll((buttons) => buttons.map((button) => {
      const r = button.getBoundingClientRect();
      return { width: r.width, height: r.height, left: r.left, right: r.right };
    }));
    for (const control of controls) {
      assert.ok(control.width >= 44 && control.height >= 44, 'message menu actions have full touch targets');
      assert.ok(control.left >= 0 && control.right <= width, 'message menu actions fit even cover screens');
    }
    await h.page.keyboard.press('Escape');
  }
  // Populate enough DOM rows to exercise scrolling without filling the
  // encrypted room's record quota with layout fixtures.
  await h.page.evaluate(() => {
    const log = document.getElementById('room-messages')!;
    for (let i = 0; i < 40; i++) {
      const li = document.createElement('li');
      li.className = 'nb-sys';
      li.textContent = `Layout fixture ${i}: ${'long text '.repeat(8)}`;
      log.prepend(li);
    }
    log.scrollTop = log.scrollHeight;
  });
  await h.page.waitForFunction(() => {
    const log = document.getElementById('room-messages')!;
    return log.scrollHeight - log.scrollTop - log.clientHeight < 2;
  });
  await viewport(350, 0);
  await h.page.waitForFunction(() => {
    const log = document.getElementById('room-messages')!;
    return log.scrollHeight - log.scrollTop - log.clientHeight < 2;
  });
  await h.page.evaluate(() => { document.getElementById('room-messages')!.scrollTop = 100; });
  await h.page.waitForSelector('#room-jump:not([hidden])');
  await viewport(400, 20);
  assert.ok(await h.page.$eval('#room-messages', (log) => Math.abs(log.scrollTop - 100) < 2), 'keyboard changes preserve the place in older messages');
  await h.page.click('#room-jump');
  await h.page.waitForFunction(() => {
    const log = document.getElementById('room-messages')!;
    return log.scrollHeight - log.scrollTop - log.clientHeight < 2;
  });
  // Keep zoom accessible: do not shrink/reflow the app to a zoomed viewport.
  const heightBeforeZoom = await h.page.$eval('body', (body) => body.style.getPropertyValue('--nb-room-height'));
  await viewport(200, 25, 2);
  assert.equal(await h.page.$eval('body', (body) => body.style.getPropertyValue('--nb-room-height')), heightBeforeZoom);
  await viewport(null);
  await h.page.setViewportSize({ width: 844, height: 390 });
  await viewport(null);
  await checkLayout(0, 390);
  await capture('chat-landscape');
  // Dialogs remain reachable above a keyboard, including their close action.
  await h.page.click('#room-invite-open');
  const sheet = await h.page.locator('#room-invite-dialog').boundingBox();
  assert.ok(sheet && Math.abs(sheet.y + sheet.height - 378) <= 1, 'mobile panels sit near the bottom of the visible viewport');
  await h.page.fill('#room-invite-label', 'Invite label');
  await viewport(250, 30);
  const dialog = await h.page.locator('#room-invite-dialog').boundingBox();
  assert.ok(dialog && dialog.y >= 30 && dialog.y + dialog.height <= 280, 'invite dialog fits above the keyboard');
  await h.page.click('#room-invite-close');
  await viewport(null);
  await h.page.click('#room-menu-open');
  await h.page.click('#room-menu-destroy');
  await h.page.click('#room-destroy-confirm');
  await h.page.waitForSelector('#problem:not([hidden])');
  await viewport(240, 40);
  assert.ok(await h.page.evaluate(() => !document.body.classList.contains('nb-in-room') &&
    !document.body.classList.contains('nb-room-keyboard') &&
    !document.body.style.getPropertyValue('--nb-room-height') &&
    !document.body.style.getPropertyValue('--nb-room-top')), 'ending clears viewport state and listeners');
  assert.equal(await h.page.locator('#room-messages li').count(), 0, 'ending still clears the conversation');
  await h.check();
});


test('mobile sender safety codes stay fully visible beside edited messages', async (t) => {
  await restartAPI();
  t.after(() => restartAPI());
  const creator = await open();
  const guest = await open();
  t.after(() => Promise.all([creator.context.close(), guest.context.close()]));
  await goto(creator, `${origin}/chat`);
  await creator.page.fill('#room-you', 'Alex');
  await creator.page.click('#room-create-submit');
  await creator.page.waitForSelector('#room-chat:not([hidden])');
  await creator.page.click('#room-invite-open');
  await creator.page.fill('#room-invite-label', 'Alex');
  await creator.page.click('#room-invite-create');
  await creator.page.waitForSelector('#room-invite-result:not([hidden])');
  const link = (await creator.page.textContent('#room-invite-link'))!;
  await creator.page.click('#room-invite-close');
  await goto(guest, link);
  await guest.page.fill('#room-join-name', 'Alex');
  await guest.page.click('#room-join-submit');
  await guest.page.waitForSelector('#room-chat:not([hidden])');
  await guest.page.fill('#room-text', 'I will check this afternoon.');
  await guest.page.press('#room-text', 'Enter');
  await creator.page.waitForSelector('.nb-m:not(.nb-own) .nb-tag');
  await guest.page.press('#room-text', 'ArrowUp');
  await guest.page.fill('#room-text', 'Sure. I will check this afternoon.');
  await guest.page.press('#room-text', 'Enter');
  await creator.page.waitForSelector('.nb-m:not(.nb-own) .nb-m-edited');
  const tag = creator.page.locator('.nb-m:not(.nb-own) .nb-m-name .nb-tag');
  const shortCode = (await tag.textContent())!;
  assert.match(shortCode, /^\d{5} \d{5} \d{5}$/);
  for (const code of [shortCode, `${shortCode} ${shortCode}`]) {
    // The full six-group code is used when short safety-code prefixes clash.
    await tag.evaluate((tag, code) => { tag.textContent = code; }, code);
    for (const width of [280, 320, 390]) {
      await creator.page.setViewportSize({ width, height: 740 });
      const layout = await tag.evaluate((tag) => {
        const name = tag.closest('.nb-m-name')!.getBoundingClientRect();
        const range = document.createRange();
        range.selectNodeContents(tag);
        return { name: { left: name.left, right: name.right, top: name.top, bottom: name.bottom }, fragments: [...range.getClientRects()].map((r) => ({ left: r.left, right: r.right, top: r.top, bottom: r.bottom })) };
      });
      for (const fragment of layout.fragments) {
        assert.ok(fragment.left >= layout.name.left - 1 && fragment.right <= layout.name.right + 1, `all safety-code digits fit at ${width}px`);
        assert.ok(fragment.top >= layout.name.top - 1 && fragment.bottom <= layout.name.bottom + 1, 'wrapped security codes remain fully visible');
      }
    }
  }
  await creator.check();
  await guest.check();
});

test('room expiry uses the signed end on the first batch and clears locally without the API', async (t) => {
  await restartAPI();
  t.after(() => restartAPI());
  for (const mode of ['extended-api', 'ready-to-send'] as const) {
    const h = await open({ hasTouch: true });
    t.after(() => h.context.close());
    await h.page.addInitScript(() => {
      const original = Date.now.bind(Date);
      let offset = 0;
      Date.now = () => original() + offset;
      Object.assign(window, { __advanceRoomClock: (ms: number) => { offset = ms; } });
    });
    if (mode === 'extended-api') {
      await h.page.route('**/api/v1/rooms/*/records?*', async (route) => {
        if (new URL(route.request().url()).searchParams.get('after') !== '0') {
          await route.fulfill({ status: 503, contentType: 'application/json', headers: { 'Access-Control-Allow-Origin': origin }, body: '{"error":"offline fixture"}' });
          return;
        }
        const response = await route.fetch();
        const data = await response.json();
        await route.fulfill({ response, body: JSON.stringify({ ...data, expires_in: 86400 }) });
      });
    }
    await goto(h, `${origin}/chat`);
    await h.page.fill('#room-you', 'Expiry tester');
    await h.page.fill('#room-name', 'Expiry fixture');
    await h.page.selectOption('#room-expiry', '300');
    await h.page.click('#room-create-submit');
    await h.page.waitForSelector('#room-chat:not([hidden])');
    if (mode === 'extended-api') {
      await h.page.waitForFunction(() => /Self-destructs in [45]m/.test(document.getElementById('room-expires')?.textContent ?? ''));
    } else {
      await h.page.waitForFunction(() => !(document.getElementById('room-text') as HTMLTextAreaElement).disabled);
      await h.page.fill('#room-text', 'Private expiring draft');
    }
    const posts = h.sent.filter((s) => s.method === 'POST' && s.path.endsWith('/records')).length;
    await h.page.evaluate((mode) => {
      (window as unknown as { __advanceRoomClock: (ms: number) => void }).__advanceRoomClock(301000);
      if (mode === 'ready-to-send') (document.getElementById('room-composer') as HTMLFormElement).requestSubmit();
      else document.dispatchEvent(new Event('visibilitychange'));
    }, mode);
    await h.page.waitForSelector('#problem:not([hidden])');
    assert.equal(await h.page.textContent('#problem-title'), 'This Null Chat has expired');
    assert.equal(await h.page.inputValue('#room-text'), '');
    assert.equal(await h.page.textContent('#room-messages'), '');
    assert.equal(await h.page.evaluate(() => sessionStorage.length), 0);
    assert.equal(h.sent.filter((s) => s.method === 'POST' && s.path.endsWith('/records')).length, posts, 'expiry prevents any later message/key POST');
    await h.check(mode === 'extended-api' ? /status of 503/ : undefined);
    await h.context.close();
  }
});

test('cloning a discussion disposes its pending refresh and clears comment drafts', { timeout: 60_000 }, async () => {
  const { share } = await createPaste({ text: 'Original discussion text.', discussion: true });
  const h = await open();
  let releaseRefresh: () => void = () => {};
  const held = new Promise<void>((resolve) => { releaseRefresh = resolve; });
  let refreshArrived: () => void = () => {};
  const arrived = new Promise<void>((resolve) => { refreshArrived = resolve; });
  try {
    await goto(h, share);
    await h.page.waitForSelector('#comments-empty:not([hidden])');
    await h.page.fill('#comment-name', 'Private commenter');
    await h.page.fill('#comment-text', 'Private comment that must stay cleared after Clone.');
    await h.page.click('#comment-submit');
    await h.page.waitForSelector('#comment-list > .nb-comment');
    await h.page.click('#comment-list > .nb-comment .nb-link-btn');
    await h.page.fill('#comment-text', 'Private unfinished reply');
    const endpoint = `${apiOrigin}/api/v1/pastes/${new URL(share).pathname.split('/').pop()}/comments`;
    await h.page.route(endpoint, async (route) => {
      const response = await route.fetch();
      refreshArrived();
      await held;
      await route.fulfill({ response });
    });
    await h.page.click('#comments-refresh');
    await arrived;
    await h.page.click('#view-clone');
    await h.page.waitForSelector('#create:not([hidden])');
    assert.equal(await h.page.inputValue('#text'), 'Original discussion text.');
    assert.equal(await h.page.locator('#comment-list > .nb-comment').count(), 0);
    assert.equal(await h.page.inputValue('#comment-name'), '');
    assert.equal(await h.page.inputValue('#comment-text'), '');
    assert.equal(await h.page.textContent('#reply-name'), '');
    releaseRefresh();
    // The refresh's finally block is reached after its response has been
    // consumed; this avoids a timing-based assertion about a pending fetch.
    await h.page.waitForFunction(() => !document.getElementById('comments-refresh')!.hasAttribute('aria-busy'));
    assert.equal(await h.page.locator('#comment-list > .nb-comment').count(), 0, 'late authenticated comments cannot refill the cleared view');
    assert.equal(await h.page.textContent('#comment-list'), '');
    assert.equal(await h.page.inputValue('#comment-name'), '');
    assert.equal(await h.page.inputValue('#comment-text'), '');
    assert.ok(await h.page.isHidden('#view'));
    assert.ok(await h.page.locator('#text').evaluate((element) => element === document.activeElement), 'a completed refresh does not steal focus from the draft');
    const calls = h.apiCalls.length;
    await h.page.evaluate(async () => {
      document.getElementById('comments-refresh')!.click();
      await Promise.resolve();
      await Promise.resolve();
    });
    assert.equal(h.apiCalls.length, calls, 'disposed refresh controls cannot start another request');
    await h.check();
  } finally {
    releaseRefresh();
    await h.context.close();
  }
});

// Gate lifecycle regressions use delayed real API responses. A synthetic
// pagehide keeps the document inspectable while exercising departure cleanup.
test('room creation cannot resume after departure during a delayed response', { timeout: 120_000 }, async (t) => {
  await restartAPI();
  t.after(() => restartAPI());
  for (const stage of ['create', 'first-record', 'last-record'] as const) {
    const h = await open();
    t.after(() => h.context.close());
    const reached = Promise.withResolvers<void>();
    const release = Promise.withResolvers<void>();
    const delivered = Promise.withResolvers<void>();
    t.after(() => release.resolve());
    let records = 0;
    await h.page.route('**/api/v1/rooms**', async (route) => {
      const req = route.request();
      const pathname = new URL(req.url()).pathname;
      const record = req.method() === 'POST' && pathname.endsWith('/records');
      if (record) records++;
      const hold = req.method() === 'POST' && (stage === 'create'
        ? pathname === '/api/v1/rooms'
        : record && records === (stage === 'first-record' ? 1 : 2));
      if (!hold) { await route.continue(); return; }
      const response = await route.fetch();
      reached.resolve();
      await release.promise;
      await route.fulfill({ response });
      delivered.resolve();
    });
    await goto(h, `${origin}/chat`);
    await h.page.fill('#room-you', 'Departure tester');
    await h.page.fill('#room-name', 'Private name');
    await h.page.check('#room-password-switch');
    await h.page.fill('#room-password', 'private password');
    await h.page.click('#room-create-submit');
    await reached.promise;
    const writes = h.sent.filter((s) => s.method === 'POST').length;
    await h.page.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true })));
    for (const id of ['room-you', 'room-name', 'room-password']) assert.equal(await h.page.inputValue(`#${id}`), '', `${stage}: ${id} cleared`);
    release.resolve();
    await delivered.promise;
    await h.page.waitForFunction(() => !document.getElementById('room-create-form')!.hasAttribute('aria-busy'));
    assert.equal(h.page.url(), `${origin}/chat`, `${stage}: no late navigation`);
    assert.equal(await h.page.evaluate(() => sessionStorage.length), 0, `${stage}: no late session`);
    assert.equal(h.sent.filter((s) => s.method === 'POST').length, writes, `${stage}: no follow-up record`);
    assert.equal(await h.page.isVisible('#room-chat'), false);
    await h.check();
    await h.context.close();
  }
});

test('room joining cannot resume or keep a tentative session after departure', { timeout: 120_000 }, async (t) => {
  await restartAPI();
  t.after(() => restartAPI());
  const creator = await open();
  t.after(() => creator.context.close());
  await goto(creator, `${origin}/chat`);
  await creator.page.fill('#room-you', 'Ada');
  await creator.page.check('#room-password-switch');
  await creator.page.fill('#room-password', 'private password');
  await creator.page.click('#room-create-submit');
  await creator.page.waitForSelector('#room-chat:not([hidden])');
  await creator.page.waitForFunction(() => !(document.getElementById('room-text') as HTMLTextAreaElement).disabled);
  for (const stage of ['join', 'check', 'post'] as const) {
    await creator.page.click('#room-invite-open');
    await creator.page.fill('#room-invite-label', `Departing ${stage}`);
    await creator.page.click('#room-invite-create');
    await creator.page.waitForSelector('#room-invite-result:not([hidden])');
    const link = (await creator.page.textContent('#room-invite-link'))!;
    await creator.page.click('#room-invite-close');
    const h = await open();
    t.after(() => h.context.close());
    const reached = Promise.withResolvers<void>();
    const release = Promise.withResolvers<void>();
    const delivered = Promise.withResolvers<void>();
    t.after(() => release.resolve());
    await h.page.route('**/api/v1/rooms/**', async (route) => {
      const req = route.request();
      const url = new URL(req.url());
      const hold = stage === 'join' ? req.method() === 'POST' && url.pathname.endsWith('/join')
        : stage === 'check' ? req.method() === 'GET' && url.pathname.endsWith('/records')
          : req.method() === 'POST' && url.pathname.endsWith('/records');
      if (!hold) { await route.continue(); return; }
      const response = await route.fetch();
      reached.resolve();
      await release.promise;
      await route.fulfill({ response });
      delivered.resolve();
    });
    await goto(h, link);
    await h.page.waitForSelector('#room-join:not([hidden])');
    await h.page.fill('#room-join-name', `Departing ${stage}`);
    await h.page.fill('#room-join-password', 'private password');
    await h.page.click('#room-join-submit');
    await reached.promise;
    const requests = h.sent.length;
    if (stage === 'post') assert.equal(await h.page.evaluate(() => sessionStorage.length), 1, 'posting uses a tentative session');
    await h.page.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true })));
    assert.equal(await h.page.inputValue('#room-join-name'), '');
    assert.equal(await h.page.inputValue('#room-join-password'), '');
    assert.equal(await h.page.evaluate(() => sessionStorage.length), 0, `${stage}: tentative keys cleared`);
    release.resolve();
    await delivered.promise;
    // Drain browser tasks after the held response body, including JSON parsing.
    await h.page.evaluate(async () => { for (let i = 0; i < 5; i++) await new Promise((r) => setTimeout(r, 0)); });
    assert.equal(h.sent.length, requests, `${stage}: no later fetch or record`);
    assert.equal(await h.page.evaluate(() => sessionStorage.length), 0, `${stage}: session stays cleared`);
    assert.equal(await h.page.isVisible('#room-chat'), false);
    assert.equal(await h.page.isVisible('#room-waiting'), false);
    await h.check();
    await h.context.close();
  }
});

test('saved signed room expiry survives reload when the API hides settings and extends its countdown', { timeout: 60_000 }, async (t) => {
  await restartAPI();
  t.after(() => restartAPI());
  const h = await open();
  t.after(() => h.context.close());
  await h.page.addInitScript(() => {
    const original = Date.now.bind(Date);
    let offset = 0;
    Date.now = () => original() + offset;
    Object.assign(window, { __advanceSavedExpiry: (ms: number) => { offset = ms; } });
  });
  await goto(h, `${origin}/chat`);
  await h.page.fill('#room-you', 'Expiry tester');
  await h.page.selectOption('#room-expiry', '300');
  await h.page.click('#room-create-submit');
  await h.page.waitForSelector('#room-chat:not([hidden])');
  await h.page.waitForFunction(() => !(document.getElementById('room-text') as HTMLTextAreaElement).disabled);
  const saved = await h.page.evaluate(() => {
    const entry = Object.entries(sessionStorage).find(([key]) => key.startsWith('nullbin.room.'))!;
    return { key: entry[0], session: JSON.parse(entry[1]) as { ends: number } };
  });
  assert.ok(Number.isSafeInteger(saved.session.ends) && saved.session.ends > Date.now(), 'verified expiry is saved');
  await h.page.route('**/api/v1/rooms/*/records?*', async (route) => {
    const url = new URL(route.request().url());
    const response = await route.fetch();
    const data = await response.json();
    // Return only the creator join, with valid indexes. The signed room
    // settings record is deliberately omitted from every restored fetch.
    const records = url.searchParams.get('after') === '0' ? data.records.slice(0, 1) : [];
    await route.fulfill({ response, body: JSON.stringify({ records, next: 1, expires_in: 86400 }) });
  });
  await h.page.reload();
  await h.page.waitForFunction(() => /^Self-destructs in [45]m/.test(document.getElementById('room-expires')?.textContent ?? ''));
  assert.equal(await h.page.evaluate((key) => JSON.parse(sessionStorage.getItem(key)!).ends, saved.key), saved.session.ends, 'API countdown cannot replace the saved end');
  const posts = h.sent.filter((s) => s.method === 'POST' && s.path.endsWith('/records')).length;
  await h.page.evaluate(() => {
    (window as unknown as { __advanceSavedExpiry: (ms: number) => void }).__advanceSavedExpiry(301000);
    document.dispatchEvent(new Event('visibilitychange'));
  });
  await h.page.waitForSelector('#problem:not([hidden])');
  assert.equal(await h.page.textContent('#problem-title'), 'This Null Chat has expired');
  assert.equal(await h.page.evaluate(() => sessionStorage.length), 0);
  assert.equal(await h.page.textContent('#room-messages'), '');
  assert.equal(h.sent.filter((s) => s.method === 'POST' && s.path.endsWith('/records')).length, posts, 'expired restored chat cannot send');
  await h.check();
});

test('joining refuses already expired signed settings before posting or saving keys', { timeout: 60_000 }, async (t) => {
  await restartAPI();
  t.after(() => restartAPI());
  const creator = await open();
  t.after(() => creator.context.close());
  await goto(creator, `${origin}/chat`);
  await creator.page.fill('#room-you', 'Expiry tester');
  await creator.page.selectOption('#room-expiry', '300');
  await creator.page.click('#room-create-submit');
  await creator.page.waitForSelector('#room-chat:not([hidden])');
  await creator.page.waitForFunction(() => !(document.getElementById('room-text') as HTMLTextAreaElement).disabled);
  await creator.page.click('#room-invite-open');
  await creator.page.fill('#room-invite-label', 'Late joiner');
  await creator.page.click('#room-invite-create');
  await creator.page.waitForSelector('#room-invite-result:not([hidden])');
  const link = (await creator.page.textContent('#room-invite-link'))!;
  const h = await open();
  t.after(() => h.context.close());
  // The API remains live; only this joining page has passed the end
  // authenticated by the creator's room record.
  await h.page.addInitScript(() => {
    const original = Date.now.bind(Date);
    Date.now = () => original() + 301000;
  });
  await goto(h, link);
  await h.page.waitForSelector('#room-join:not([hidden])');
  await h.page.fill('#room-join-name', 'Late joiner');
  await h.page.click('#room-join-submit');
  await h.page.waitForSelector('#problem:not([hidden])');
  assert.equal(await h.page.textContent('#problem-title'), 'This Null Chat has expired');
  assert.equal(await h.page.evaluate(() => sessionStorage.length), 0);
  assert.equal(await h.page.inputValue('#room-join-name'), '');
  assert.equal(h.sent.filter((s) => s.method === 'POST' && s.path.endsWith('/records')).length, 0, 'an expired join never announces keys');
  assert.equal(await h.page.isVisible('#room-chat'), false);
  await h.check();
});

test('Null Chat: invite QR clears on close, sound toggle works, and encrypted files keep real extensions visible without auto-fetching', { timeout: 60_000 }, async (t) => {
  await restartAPI();
  t.after(() => restartAPI());
  const a = await open();
  t.after(() => a.context.close());
  await goto(a, `${origin}/chat`);
  await a.page.fill('#room-you', 'Ada');
  await a.page.click('#room-create-submit');
  await a.page.waitForSelector('#room-chat:not([hidden])');
  await a.page.waitForFunction(() => !(document.getElementById('room-text') as HTMLTextAreaElement).disabled);

  // Sound toggle starts off and flips aria-pressed cleanly under CSP.
  assert.equal(await a.page.getAttribute('#room-sound-toggle', 'aria-pressed'), 'false');
  await a.page.click('#room-sound-toggle');
  assert.equal(await a.page.getAttribute('#room-sound-toggle', 'aria-pressed'), 'true');

  // Local QR code inside Invite dialog renders SVG and wipes it when closed.
  await a.page.click('#room-invite-open');
  await a.page.fill('#room-invite-label', 'Bob');
  await a.page.click('#room-invite-create');
  await a.page.waitForSelector('#room-invite-result:not([hidden])');
  const link = (await a.page.textContent('#room-invite-link'))!;
  assert.equal(await a.page.getAttribute('#room-invite-qr-toggle', 'aria-expanded'), 'false');
  await a.page.click('#room-invite-qr-toggle');
  assert.equal(await a.page.getAttribute('#room-invite-qr-toggle', 'aria-expanded'), 'true');
  assert.equal(await a.page.locator('#room-invite-qr svg').count(), 1, 'invite QR rendered locally as SVG');
  await a.page.click('#room-invite-close');
  assert.equal(await a.page.locator('#room-invite-qr svg').count(), 0, 'invite QR cleared on dialog close');
  assert.equal(await a.page.getAttribute('#room-invite-qr-toggle', 'aria-expanded'), 'false');

  // Bob joins.
  const b = await open();
  t.after(() => b.context.close());
  await goto(b, link);
  await b.page.waitForSelector('#room-join:not([hidden])');
  await b.page.fill('#room-join-name', 'Bob');
  await b.page.click('#room-join-submit');
  await b.page.waitForSelector('#room-chat:not([hidden])');
  await b.page.waitForFunction(() => !(document.getElementById('room-text') as HTMLTextAreaElement).disabled);

  // Ada attaches and sends a PNG image; Bob never auto-fetches the paste.
  await a.page.setInputFiles('#room-file', { name: 'secret-photo.png', mimeType: 'image/png', buffer: makePng(20, 12) });
  await a.page.waitForSelector('#room-attach-bar:not([hidden])');
  await a.page.click('#room-send');
  await b.page.waitForSelector('#room-messages .nb-m-file', { timeout: 30_000 });
  assert.equal(b.sent.filter((s) => s.method === 'GET' && s.path.startsWith('/api/v1/pastes/')).length, 0, 'attachments must never auto-fetch');

  // Explicit click loads, authenticates, and renders the image, then hides it cleanly.
  await b.page.click('#room-messages .nb-m-file button:has-text("Show image")');
  await b.page.waitForSelector('#room-messages .nb-m-file-img', { timeout: 30_000 });
  const dims = await b.page.evaluate(() => {
    const img = document.querySelector<HTMLImageElement>('#room-messages .nb-m-file-img');
    return img ? { complete: img.complete, w: img.naturalWidth, h: img.naturalHeight } : null;
  });
  assert.deepEqual(dims, { complete: true, w: 20, h: 12 });
  await b.page.click('#room-messages .nb-m-file button:has-text("Hide image")');
  assert.equal(await b.page.locator('#room-messages .nb-m-file-img').count(), 0);
  await b.page.waitForTimeout(100);
  assert.equal(await b.page.locator('#room-messages .nb-m-file-note:not([hidden])').count(), 0, 'hiding an image must not trigger a decode error');

  // A long decoy filename ending in .pdf.exe keeps .exe visible on narrow mobile viewports.
  const decoyName = `${'quarterly-financial-report-'.repeat(6)}final-v2-copy.pdf.exe`;
  assert.ok(decoyName.length > 170);
  await a.page.setInputFiles('#room-file', { name: decoyName, mimeType: 'application/octet-stream', buffer: Buffer.from('not a pdf') });
  await a.page.waitForSelector('#room-attach-bar:not([hidden])');
  await a.page.click('#room-send');
  await b.page.waitForFunction(() => document.querySelectorAll('#room-messages .nb-m-file').length === 2, undefined, { timeout: 30_000 });
  await b.page.setViewportSize({ width: 360, height: 740 });
  const secondCard = b.page.locator('#room-messages .nb-m-file').nth(1);
  const ext = secondCard.locator('.nb-m-file-ext');
  assert.equal(await ext.isVisible(), true);
  assert.equal(await ext.textContent(), '.exe');
  const cardBox = await secondCard.boundingBox();
  const extBox = await ext.boundingBox();
  assert.ok(cardBox && extBox && extBox.width > 0 && extBox.x + extBox.width <= cardBox.x + cardBox.width + 1 && extBox.x + extBox.width <= 360, `trailing .exe extension stays visible inside the card on mobile: ${JSON.stringify({ cardBox, extBox })}`);

  await a.check();
  await b.check();
});

test('Null Chat: self-destruct right after uploading a file ends cleanly with no 404 and deletes the paste', { timeout: 60_000 }, async (t) => {
  await restartAPI();
  t.after(() => restartAPI());
  const a = await open();
  t.after(() => a.context.close());
  await goto(a, `${origin}/chat`);
  await a.page.fill('#room-you', 'Ada');
  await a.page.click('#room-create-submit');
  await a.page.waitForSelector('#room-chat:not([hidden])');
  await a.page.waitForFunction(() => !(document.getElementById('room-text') as HTMLTextAreaElement).disabled);

  await a.page.setInputFiles('#room-file', { name: 'ephemeral.txt', mimeType: 'text/plain', buffer: Buffer.from('burn with chat') });
  await a.page.waitForSelector('#room-attach-bar:not([hidden])');
  await a.page.click('#room-send');
  await a.page.waitForSelector('#room-messages .nb-m-file', { timeout: 30_000 });

  const fin = a.sent.find((s) => s.method === 'POST' && /^\/api\/v1\/pastes\/[0-9a-f]{32}\/finalize$/.test(s.path));
  assert.ok(fin, 'file attachment uploaded as a paste');
  const pasteId = fin.path.split('/')[4]!;

  // Self-destruct immediately while long-polling is active.
  await a.page.click('#room-destroy');
  await a.page.waitForSelector('#room-destroy-dialog[open]');
  await a.page.click('#room-destroy-confirm');
  await a.page.waitForSelector('#problem:not([hidden])');
  assert.equal(await a.page.textContent('#problem-title'), 'Null Chat destroyed');
  await a.check(); // fails on any stray console 404

  // The uploaded paste was deleted on the server.
  const check = await fetch(`${apiOrigin}/api/v1/pastes/${pasteId}`);
  assert.equal(check.status, 404, 'uploaded paste was deleted on self-destruct');
});

test('Null Chat: a file’s lifetime is the sender’s choice, and never outlives the chat', { timeout: 60_000 }, async (t) => {
  await restartAPI();
  t.after(() => restartAPI());
  const a = await open();
  t.after(() => a.context.close());
  await goto(a, `${origin}/chat`);
  await a.page.fill('#room-you', 'Ada');
  await a.page.click('#room-create-submit'); // the default: a chat for 1 day
  await a.page.waitForSelector('#room-chat:not([hidden])');
  await a.page.waitForFunction(() => !(document.getElementById('room-text') as HTMLTextAreaElement).disabled);

  await a.page.setInputFiles('#room-file', { name: 'notes.txt', mimeType: 'text/plain', buffer: Buffer.from('short-lived') });
  await a.page.waitForSelector('#room-attach-bar:not([hidden])');
  // A 1-day chat has just under a day left: a 1-day file would outlive it.
  const offered = await a.page.$$eval('#room-attach-expiry option', (os) => os.map((o) => (o as HTMLOptionElement).value));
  assert.deepEqual(offered, ['300', '1800', '3600', '10800', '43200']);
  assert.equal(await a.page.inputValue('#room-attach-expiry'), '43200', 'the longest lifetime that ends before the chat is preselected');

  await a.page.selectOption('#room-attach-expiry', '3600');
  await a.page.click('#room-send');
  await a.page.waitForSelector('#room-messages .nb-m-file', { timeout: 30_000 });
  const create = a.sent.find((s) => s.method === 'POST' && s.path === '/api/v1/pastes');
  assert.ok(create?.body, 'file attachment created as a paste');
  assert.equal(JSON.parse(create.body.toString()).expires_in, 3600, 'the paste gets the chosen lifetime');

  // The choice carries over to the next attachment while it still fits.
  await a.page.setInputFiles('#room-file', { name: 'more.txt', mimeType: 'text/plain', buffer: Buffer.from('again') });
  await a.page.waitForSelector('#room-attach-bar:not([hidden])');
  assert.equal(await a.page.inputValue('#room-attach-expiry'), '3600');
  await a.page.click('#room-attach-clear');
  assert.equal(await a.page.locator('#room-attach-expiry option').count(), 0, 'clearing the attachment clears its choices');
  await a.check();
});

test('Null Chat: attaching is off in a chat too short for any file lifetime', { timeout: 60_000 }, async (t) => {
  await restartAPI();
  t.after(() => restartAPI());
  const a = await open();
  t.after(() => a.context.close());
  await goto(a, `${origin}/chat`);
  await a.page.selectOption('#room-expiry', '300'); // 5 minutes: no lifetime ends before it
  await a.page.fill('#room-you', 'Ada');
  await a.page.click('#room-create-submit');
  await a.page.waitForSelector('#room-chat:not([hidden])');
  await a.page.waitForFunction(() => !(document.getElementById('room-text') as HTMLTextAreaElement).disabled);
  assert.equal(await a.page.isDisabled('#room-attach'), true, 'the attach button is disabled');
  assert.equal(await a.page.getAttribute('#room-attach', 'title'), 'This chat ends too soon to attach a file.');
  // Pasted or dropped files are refused too, and nothing is uploaded.
  await a.page.setInputFiles('#room-file', { name: 'late.txt', mimeType: 'text/plain', buffer: Buffer.from('late') });
  assert.equal(await a.page.isHidden('#room-attach-bar'), true);
  assert.equal(a.sent.some((s) => s.path.startsWith('/api/v1/pastes')), false, 'no paste was created');
  await a.check();
});

test('Null Chat: a saved file is freed when the chat ends, and stray file drops never leave the page', { timeout: 60_000 }, async (t) => {
  await restartAPI();
  t.after(() => restartAPI());
  const a = await open({ noFileSystemAccess: true }); // the buffered download, not the save dialog
  t.after(() => a.context.close());
  await a.page.addInitScript(() => {
    const w = window as unknown as { __made: string[]; __revoked: string[] };
    w.__made = [];
    w.__revoked = [];
    const create = URL.createObjectURL.bind(URL);
    const revoke = URL.revokeObjectURL.bind(URL);
    URL.createObjectURL = (o: Blob | MediaSource) => { const u = create(o); w.__made.push(u); return u; };
    URL.revokeObjectURL = (u: string) => { w.__revoked.push(u); revoke(u); };
  });
  await goto(a, `${origin}/chat`);
  await a.page.fill('#room-you', 'Ada');
  await a.page.click('#room-create-submit');
  await a.page.waitForSelector('#room-chat:not([hidden])');
  await a.page.waitForFunction(() => !(document.getElementById('room-text') as HTMLTextAreaElement).disabled);

  // A file dropped outside the chat area is ignored instead of opened.
  const prevented = await a.page.evaluate(() => {
    const dt = new DataTransfer();
    dt.items.add(new File(['x'], 'stray.txt', { type: 'text/plain' }));
    const target = document.querySelector('header') ?? document.body;
    const over = new DragEvent('dragover', { dataTransfer: dt, bubbles: true, cancelable: true });
    const drop = new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true });
    target.dispatchEvent(over);
    target.dispatchEvent(drop);
    return over.defaultPrevented && drop.defaultPrevented;
  });
  assert.equal(prevented, true, 'stray drops are cancelled, so the browser does not open the file');

  await a.page.setInputFiles('#room-file', { name: 'kept.txt', mimeType: 'text/plain', buffer: Buffer.from('decrypted secret') });
  await a.page.waitForSelector('#room-attach-bar:not([hidden])');
  await a.page.click('#room-send');
  const card = a.page.locator('#room-messages .nb-m-file');
  await card.waitFor({ timeout: 30_000 });
  const before = await a.page.evaluate(() => (window as unknown as { __made: string[] }).__made.length);
  const [download] = await Promise.all([a.page.waitForEvent('download'), card.getByRole('button', { name: 'Save file' }).click()]);
  assert.equal(download.suggestedFilename(), 'kept.txt');
  const url = await a.page.evaluate((n) => (window as unknown as { __made: string[] }).__made[n], before);
  assert.ok(url?.startsWith('blob:'), 'the decrypted file went to the browser as a blob URL');
  assert.equal(await a.page.evaluate((u) => (window as unknown as { __revoked: string[] }).__revoked.includes(u), url), false, 'still available while the browser saves it');

  // Ending the chat frees it at once, not a minute later.
  await a.page.click('#room-destroy');
  await a.page.waitForSelector('#room-destroy-dialog[open]');
  await a.page.click('#room-destroy-confirm');
  await a.page.waitForSelector('#problem:not([hidden])');
  assert.equal(await a.page.evaluate((u) => (window as unknown as { __revoked: string[] }).__revoked.includes(u), url), true, 'the decrypted copy is freed when the chat ends');
  await a.check();
});

test('Null Chat: replies to a file keep its extension visible, are not marked edited, and drop cursors tell the truth', { timeout: 60_000 }, async (t) => {
  await restartAPI();
  t.after(() => restartAPI());
  const a = await open();
  t.after(() => a.context.close());
  await goto(a, `${origin}/chat`);
  await a.page.fill('#room-you', 'Ada');
  await a.page.click('#room-create-submit');
  await a.page.waitForSelector('#room-chat:not([hidden])');
  await a.page.waitForFunction(() => !(document.getElementById('room-text') as HTMLTextAreaElement).disabled);

  // Dragging a file over the chat offers to attach it; anywhere else says no.
  // (A script-made DataTransfer ignores dropEffect, so record what is set.)
  const effects = await a.page.evaluate(() => {
    const over = (target: Element) => {
      const dt = new DataTransfer();
      dt.items.add(new File(['x'], 'x.txt', { type: 'text/plain' }));
      let effect = 'unset';
      Object.defineProperty(dt, 'dropEffect', { get: () => effect, set: (v: string) => { effect = v; }, configurable: true });
      const e = new DragEvent('dragover', { dataTransfer: dt, bubbles: true, cancelable: true });
      target.dispatchEvent(e);
      return `${effect}${e.defaultPrevented ? '' : ' (not cancelled)'}`;
    };
    return { chat: over(document.getElementById('room-messages')!), outside: over(document.querySelector('header') ?? document.body) };
  });
  assert.deepEqual(effects, { chat: 'copy', outside: 'none' });

  const decoy = `${'quarterly-financial-report-'.repeat(6)}final.pdf.exe`;
  await a.page.setInputFiles('#room-file', { name: decoy, mimeType: 'application/octet-stream', buffer: Buffer.from('x') });
  await a.page.waitForSelector('#room-attach-bar:not([hidden])');
  assert.equal(await a.page.textContent('#room-attach-name .nb-m-file-ext'), '.exe', 'the attach bar keeps the extension');
  await a.page.click('#room-send');
  const fileMsg = a.page.locator('#room-messages .nb-m', { has: a.page.locator('.nb-m-file') });
  await fileMsg.waitFor({ timeout: 30_000 });

  await fileMsg.locator('.nb-m-bubble').hover();
  await fileMsg.locator('.nb-m-more').click();
  await a.page.click('.nb-menu-item:has-text("Reply")');
  assert.equal(await a.page.textContent('#room-context-quote .nb-m-file-ext'), '.exe', 'the reply bar keeps the extension');
  await a.page.fill('#room-text', 'is this safe?');
  await a.page.click('#room-send');
  const reply = a.page.locator('#room-messages .nb-m', { hasText: 'is this safe?' }).last();
  await reply.locator('.nb-m-quote').waitFor({ timeout: 30_000 });
  assert.equal(await reply.locator('.nb-m-quote .nb-m-file-ext').textContent(), '.exe', 'the quote keeps the extension');
  const ext = await reply.locator('.nb-m-quote .nb-m-file-ext').boundingBox();
  const bubble = await reply.locator('.nb-m-bubble').boundingBox();
  assert.ok(ext && bubble && ext.width > 0 && ext.x + ext.width <= bubble.x + bubble.width + 1, 'and it is on screen, inside the bubble');
  assert.equal(await reply.locator('.nb-m-quote-edited').isHidden(), true, 'a file-only message is not shown as edited since');
  await a.check();
});

test('burn after reading: leaving at the warning lets go of the link, so Back cannot use an open', async () => {
  // The warning kept the key, and a page restored with Back could
  // still be opened, using an open the first reader never used.
  const { share } = await createPaste({ text: 'not opened yet', burn: true });
  const h = await open();
  await goto(h, share);
  await h.page.waitForSelector('#gate-burn', { state: 'visible' });
  await h.page.evaluate(() => {
    window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true }));
    window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }));
  });
  await h.page.waitForSelector('#problem', { state: 'visible' });
  assert.match((await h.page.textContent('#problem-title')) ?? '', /wasn’t opened/);
  assert.equal(await h.page.isVisible('#gate-burn'), false, 'the warning and its Open button are gone');
  assert.deepEqual(h.apiCalls, [], 'nothing was fetched, so no open was used');
  await h.check();
  await h.context.close();
  // The link still works for its reader.
  const r = await open();
  await goto(r, share);
  await r.page.click('#burn-open');
  await r.page.waitForSelector('#view-text-card', { state: 'visible' });
  assert.equal(await viewerText(r.page), 'not opened yet');
  await r.check();
  await r.context.close();
});

test('a draft cloned from a burn paste is not cleared when leaving it later', async () => {
  // The burn paste's leave handler stayed after Clone, and later
  // replaced the draft (or a new paste's result) with "cleared".
  const { share } = await createPaste({ text: 'clone me', burn: true });
  const h = await open();
  await goto(h, share);
  await h.page.click('#burn-open');
  await h.page.waitForSelector('#view-text-card', { state: 'visible' });
  await h.page.click('#view-clone');
  await h.page.waitForSelector('#create:not([hidden])');
  await h.page.check('#password-switch');
  await h.page.fill('#password', 'a new password');
  await h.page.evaluate(() => {
    window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true }));
    window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }));
  });
  await h.page.waitForTimeout(200);
  assert.equal(await h.page.isVisible('#problem'), false, 'the draft was not replaced');
  assert.equal(await h.page.isVisible('#create'), true);
  assert.equal(await h.page.inputValue('#text'), 'clone me');
  assert.equal(await h.page.inputValue('#password'), '');
  await h.check();
  await h.context.close();
});

test('on /chat, a pasted image never lands in the hidden paste draft', async () => {
  // The paste form is hidden on /chat, but its clipboard handler
  // still attached images pasted anywhere on the page.
  const h = await open();
  const pasteImage = () => h.page.evaluate(() => {
    const dt = new DataTransfer();
    dt.items.add(new File([new Uint8Array([0x89, 0x50, 0x4e, 0x47])], 'shot.png', { type: 'image/png' }));
    document.body.dispatchEvent(new ClipboardEvent('paste', { clipboardData: dt, bubbles: true, cancelable: true }));
  });
  await goto(h, `${origin}/chat`);
  await h.page.waitForSelector('#room-create-form:not([hidden])');
  await pasteImage();
  assert.equal(await h.page.locator('#file-list li').count(), 0, 'nothing attached to the hidden draft');
  // The same paste on the paste page attaches it, so the event did reach it.
  await goto(h, `${origin}/`);
  await h.page.waitForSelector('#create-form:not([hidden])');
  await pasteImage();
  await h.page.waitForSelector('#file-list li');
  await h.check();
  await h.context.close();
});

test('Null Chat: Revoke needs its own confirmation for each invite', async (t) => {
  // "Sure? Revoke it" survived closing the dialog, so one click
  // could revoke a newer invite without asking.
  await restartAPI();
  t.after(() => restartAPI());
  const a = await open();
  t.after(() => a.context.close());
  await goto(a, `${origin}/chat`);
  await a.page.fill('#room-you', 'Ada');
  await a.page.click('#room-create-submit');
  await a.page.waitForSelector('#room-chat:not([hidden])');
  await a.page.waitForFunction(() => !(document.getElementById('room-text') as HTMLTextAreaElement).disabled);
  const create = async (who: string) => {
    await a.page.click('#room-invite-open');
    await a.page.fill('#room-invite-label', who);
    await a.page.click('#room-invite-create');
    await a.page.waitForSelector('#room-invite-result:not([hidden])');
  };
  await create('Bob');
  await a.page.click('#room-invite-revoke');
  assert.equal(await a.page.textContent('#room-invite-revoke'), 'Sure? Revoke it');
  await a.page.click('#room-invite-close');
  await create('Cy');
  assert.equal(await a.page.textContent('#room-invite-revoke'), 'Revoke this invite', 'a new invite starts unarmed');
  await a.page.click('#room-invite-revoke');
  assert.equal(await a.page.textContent('#room-invite-revoke'), 'Sure? Revoke it', 'one click only asks');
  assert.equal(await a.page.isVisible('#room-invite-dialog'), true);
  assert.equal(a.sent.some((s) => s.path.endsWith('/remove')), false, 'nothing was revoked');
  await a.check();
});

test('Null Chat: an invite that expired before the creator could let them in is closed at once, without blaming them', { timeout: 90_000 }, async (t) => {
  // The creator's tab retried the refused admit on every check for
  // minutes, then said the invite was used after it expired, though it was
  // used in time. The server answers an admit for an expired place with 404;
  // here it is made to, with the members list saying the place expired.
  await restartAPI();
  t.after(() => restartAPI());
  const a = await open();
  t.after(() => a.context.close());
  await goto(a, `${origin}/chat`);
  await a.page.fill('#room-you', 'Ada');
  await a.page.click('#room-create-submit');
  await a.page.waitForSelector('#room-chat:not([hidden])');
  await a.page.waitForFunction(() => !(document.getElementById('room-text') as HTMLTextAreaElement).disabled);
  await a.page.click('#room-invite-open');
  await a.page.fill('#room-invite-label', 'Bob');
  await a.page.click('#room-invite-create');
  await a.page.waitForSelector('#room-invite-result:not([hidden])');
  const link = (await a.page.textContent('#room-invite-link')) ?? '';
  await a.page.click('#room-invite-close');
  let admits = 0;
  await a.page.route('**/api/v1/rooms/*/members/*/admit', (route) => {
    admits++;
    return route.fulfill({ status: 404, contentType: 'application/json', body: '{"error":"not found"}' });
  });
  await a.page.route('**/api/v1/rooms/*/members', (route) =>
    route.fulfill({ status: 200, contentType: 'application/json', body: '{"members":{"0":"joined","1":"expired"}}' }));
  const b = await open();
  t.after(() => b.context.close());
  await goto(b, link);
  await b.page.waitForSelector('#room-join:not([hidden])');
  await b.page.fill('#room-join-name', 'Bob');
  await b.page.click('#room-join-submit');
  await a.page.waitForFunction(() => /was used in time, but it expired before this tab could let them in/.test(document.getElementById('room-messages')?.textContent ?? ''), null, { timeout: 30_000 });
  assert.ok(!/after it expired/.test((await a.page.textContent('#room-messages')) ?? ''), 'the invitee is not said to be late');
  await a.page.waitForTimeout(6000); // a few more checks
  assert.equal(admits, 1, 'the refused admit is not retried');
  assert.ok(a.sent.some((s) => s.method === 'POST' && s.path.endsWith('/members/1/remove')), 'the place was closed');
  await a.check(/404/);
});

test('Null Chat: a member who only reads sends receipts on their own, shown to nobody', { timeout: 120_000 }, async (t) => {
  // Version 3: a member shown a different message than the
  // others is found even if they never write, because their tab sends what
  // it read after a while. Bob's clock is fast-forwarded past the wait.
  await restartAPI();
  t.after(() => restartAPI());
  const a = await open();
  t.after(() => a.context.close());
  await goto(a, `${origin}/chat`);
  await a.page.fill('#room-you', 'Ada');
  await a.page.click('#room-create-submit');
  await a.page.waitForSelector('#room-chat:not([hidden])');
  await a.page.waitForFunction(() => !(document.getElementById('room-text') as HTMLTextAreaElement).disabled);
  await a.page.click('#room-invite-open');
  await a.page.fill('#room-invite-label', 'Bob');
  await a.page.click('#room-invite-create');
  await a.page.waitForSelector('#room-invite-result:not([hidden])');
  const link = (await a.page.textContent('#room-invite-link')) ?? '';
  await a.page.click('#room-invite-close');
  const b = await open();
  t.after(() => b.context.close());
  await b.page.clock.install();
  await b.page.clock.resume(); // real time until fast-forwarded
  await goto(b, link);
  await b.page.waitForSelector('#room-join:not([hidden])');
  await b.page.fill('#room-join-name', 'Bob');
  await b.page.click('#room-join-submit');
  // Bob's page runs on a fake clock, so it is polled from here, not with
  // waitForFunction (which waits on the page's own timers).
  const until = async (what: string, check: () => boolean) => {
    for (let i = 0; i < 120; i++) {
      if (await b.page.evaluate(check)) return;
      await new Promise((r) => setTimeout(r, 500));
    }
    throw new Error(`Bob's page never got there: ${what}`);
  };
  await until('composer unlocked', () => !(document.getElementById('room-text') as HTMLTextAreaElement).disabled);
  // New members read only what is sent after they are let in.
  await a.page.waitForFunction(() => /Bob joined/.test(document.getElementById('room-messages')?.textContent ?? ''), null, { timeout: 30_000 });
  await a.page.fill('#room-text', 'only Bob reads this');
  await a.page.press('#room-text', 'Enter');
  await until('message read', () => /only Bob reads this/.test(document.getElementById('room-messages')?.textContent ?? ''));
  // Chat records only (version 3); key changes are control records (version 1).
  const posts = () => b.sent.filter((s) => s.method === 'POST' && s.path.endsWith('/records') && s.body?.[0] === 3).length;
  const before = posts();
  await new Promise((r) => setTimeout(r, 3000));
  assert.equal(posts(), before, 'nothing goes out right away');
  await b.page.clock.fastForward('03:00');
  for (let i = 0; i < 80 && posts() === before; i++) await new Promise((r) => setTimeout(r, 500));
  assert.equal(posts(), before + 1, 'one record with receipts alone');
  const aMessages = await a.page.locator('#room-messages .nb-m').count();
  await a.page.waitForTimeout(3000);
  assert.equal(await a.page.locator('#room-messages .nb-m').count(), aMessages, 'shown to nobody');
  assert.equal(await b.page.locator('#room-messages .nb-m.nb-own').count(), 0, 'not even to Bob');
  // Nothing new read since: no more of them.
  await b.page.clock.fastForward('15:00');
  await new Promise((r) => setTimeout(r, 25_000));
  assert.equal(posts(), before + 1, 'no receipts again without new reads');
  await a.check();
  await b.check();
});
