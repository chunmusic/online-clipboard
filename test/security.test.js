import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createApp } from '../backend/app.js';
import { ClipStore } from '../backend/store.js';
import { encryptLinkClip } from '../backend/crypto-core.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(__dirname, '..');

async function startServer(opts = {}) {
  const store = new ClipStore(':memory:');
  const handler = createApp({ store, ...opts });
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    store,
    async close() {
      await new Promise((resolve) => server.close(resolve));
      store.close();
    },
  };
}

test('Security headers and strict CSP are present on HTML and API responses', async () => {
  const srv = await startServer();
  try {
    const htmlRes = await fetch(`${srv.baseUrl}/`);
    assert.equal(htmlRes.status, 200);
    const csp = htmlRes.headers.get('content-security-policy');
    assert.ok(csp.includes("default-src 'self'"));
    assert.ok(csp.includes("script-src 'self'"));
    assert.ok(csp.includes("object-src 'none'"));
    assert.ok(csp.includes("frame-ancestors 'none'"));
    assert.equal(htmlRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(htmlRes.headers.get('x-frame-options'), 'DENY');
    assert.equal(htmlRes.headers.get('referrer-policy'), 'no-referrer');
    assert.equal(htmlRes.headers.get('cross-origin-opener-policy'), 'same-origin');

    const apiRes = await fetch(`${srv.baseUrl}/api/health`);
    assert.equal(apiRes.status, 200);
    assert.ok(apiRes.headers.get('cache-control').includes('no-store'));
    assert.equal(apiRes.headers.get('x-content-type-options'), 'nosniff');
  } finally {
    await srv.close();
  }
});

test('CSRF / prefetch protection: claim endpoints reject requests without X-Clipboard-Claim header', async () => {
  const srv = await startServer();
  try {
    const { payload } = await encryptLinkClip('protected secret');
    const createRes = await fetch(`${srv.baseUrl}/api/clips`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...payload, ttlSeconds: 600, burnAfterRead: true }),
    });
    const { id } = await createRes.json();

    // Missing header -> 403 and clip stays unburned!
    const blocked = await fetch(`${srv.baseUrl}/api/clips/${id}/claim`, { method: 'POST' });
    assert.equal(blocked.status, 403);

    const meta = await fetch(`${srv.baseUrl}/api/clips/${id}/meta`);
    assert.equal(meta.status, 200);

    // Code claim also rejects missing header
    const blockedCode = await fetch(`${srv.baseUrl}/api/codes/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ lookupHash: 'a'.repeat(64) }),
    });
    assert.equal(blockedCode.status, 403);
  } finally {
    await srv.close();
  }
});

test('Content-Type enforcement and oversized payload DoS protection (415 & 413)', async () => {
  const srv = await startServer();
  try {
    // Non-JSON content type -> 415
    const wrongType = await fetch(`${srv.baseUrl}/api/clips`, {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain' },
      body: '{"hello":"world"}',
    });
    assert.equal(wrongType.status, 415);

    // Malformed JSON -> 400
    const badJson = await fetch(`${srv.baseUrl}/api/clips`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{invalid json',
    });
    assert.equal(badJson.status, 400);

    // Oversized body (> 256 KB) -> 413
    const hugeBody = JSON.stringify({ ciphertext: 'A'.repeat(300_000) });
    const tooBig = await fetch(`${srv.baseUrl}/api/clips`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: hugeBody,
    });
    assert.equal(tooBig.status, 413);
  } finally {
    await srv.close();
  }
});

test('Path traversal and SQL injection attempts are safely rejected', async () => {
  const srv = await startServer();
  try {
    const traversalPaths = [
      '/../package.json',
      '/%2e%2e/package.json',
      '/..%2fbackend/server.js',
      '/public/../package.json',
      '/vendor/../../package.json',
    ];
    for (const p of traversalPaths) {
      const res = await fetch(`${srv.baseUrl}${p}`);
      assert.equal(res.status, 404, `Expected 404 for ${p}, got ${res.status}`);
      const text = await res.text();
      assert.ok(!text.includes('qrcode-generator'), `Leaked package.json on ${p}`);
    }

    const sqliIds = [
      encodeURIComponent("' OR '1'='1"),
      encodeURIComponent("abc'; DROP TABLE clips;--"),
    ];
    for (const badId of sqliIds) {
      const res = await fetch(`${srv.baseUrl}/api/clips/${badId}/meta`);
      assert.equal(res.status, 400);
    }
  } finally {
    await srv.close();
  }
});

test('Short-code brute-force triggers strict rate limit / lockout (429 with Retry-After)', async () => {
  const srv = await startServer({
    rateLimits: {
      codeLookup: { windowMs: 60_000, maxRequests: 10, maxConsecutiveFailures: 4, lockoutMs: 60_000 },
    },
  });
  try {
    for (let i = 0; i < 4; i++) {
      const res = await fetch(`${srv.baseUrl}/api/codes/meta`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ lookupHash: String(i).repeat(64).slice(0, 64) }),
      });
      assert.equal(res.status, 404);
    }

    // 5th attempt must be locked out with 429 + Retry-After
    const locked = await fetch(`${srv.baseUrl}/api/codes/meta`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ lookupHash: '9'.repeat(64) }),
    });
    assert.equal(locked.status, 429);
    assert.ok(Number(locked.headers.get('retry-after')) >= 1);
  } finally {
    await srv.close();
  }
});

test('Static audit: Vue frontend & built HTML use no unsafe XSS/CSP sinks (v-html, innerHTML, eval, inline scripts/styles)', () => {
  const frontendFiles = [
    path.join(projectRoot, 'frontend', 'index.html'),
    path.join(projectRoot, 'frontend', 'src', 'main.js'),
    path.join(projectRoot, 'frontend', 'src', 'App.vue'),
    path.join(projectRoot, 'frontend', 'src', 'components', 'SendPanel.vue'),
    path.join(projectRoot, 'frontend', 'src', 'components', 'ReceivePanel.vue'),
    path.join(projectRoot, 'frontend', 'src', 'components', 'ClaimPanel.vue'),
    path.join(projectRoot, 'frontend', 'src', 'components', 'QrCodeSvg.vue'),
  ];

  for (const filePath of frontendFiles) {
    assert.ok(fs.existsSync(filePath), `Missing Vue frontend file: ${filePath}`);
    const content = fs.readFileSync(filePath, 'utf8');
    assert.doesNotMatch(content, /\bv-html\b/, `Disallowed v-html in ${filePath}`);
    assert.doesNotMatch(content, /\binnerHTML\b/, `Disallowed innerHTML in ${filePath}`);
    assert.doesNotMatch(content, /\bouterHTML\b/, `Disallowed outerHTML in ${filePath}`);
    assert.doesNotMatch(content, /\binsertAdjacentHTML\b/, `Disallowed insertAdjacentHTML in ${filePath}`);
    assert.doesNotMatch(content, /\bdocument\.write\b/, `Disallowed document.write in ${filePath}`);
    assert.doesNotMatch(content, /\beval\s*\(/, `Disallowed eval in ${filePath}`);
    assert.doesNotMatch(content, /\bnew\s+Function\b/, `Disallowed new Function in ${filePath}`);
    assert.doesNotMatch(content, /\sstyle\s*=/i, `Disallowed inline style= under strict CSP in ${filePath}`);
  }

  const distHtmlPath = path.join(projectRoot, 'dist', 'index.html');
  assert.ok(fs.existsSync(distHtmlPath), 'dist/index.html must exist (run npm run build)');
  const html = fs.readFileSync(distHtmlPath, 'utf8');
  assert.doesNotMatch(html, /\son[a-z]+\s*=/i, 'No inline event handlers allowed under strict CSP');
  assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)[^>]*>/i, 'No inline <script> blocks allowed under strict CSP');
});
