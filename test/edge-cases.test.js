import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import qrcode from 'qrcode-generator';
import { createApp } from '../backend/app.js';
import { ClipStore } from '../backend/store.js';
import {
  encryptLinkClip,
  decryptLinkClip,
  encryptCodeClip,
  decryptCodeClip,
} from '../backend/crypto-core.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(__dirname, '..');

async function startServer(opts = {}) {
  const store = opts.store ?? new ClipStore(':memory:', { clock: opts.clock });
  const handler = createApp({ store, ...opts });
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    port,
    baseUrl: `http://127.0.0.1:${port}`,
    store,
    async close() {
      await new Promise((resolve) => server.close(resolve));
      if (!opts.keepStoreOpen) store.close();
    },
  };
}

test('Large 128 KB UTF-8 payload encrypts, uploads, claims, and decrypts losslessly', async () => {
  const srv = await startServer();
  try {
    // 128 KB exact UTF-8 payload (with newlines, quotes, unicode, null char, HTML)
    const unit = 'Line: <img src=x onerror=alert(1)> — café 🚀 \u0000\r\n';
    const repeatCount = Math.floor((128 * 1024) / Buffer.byteLength(unit, 'utf8'));
    const largeText = unit.repeat(repeatCount);
    assert.ok(Buffer.byteLength(largeText, 'utf8') > 120 * 1024);
    assert.ok(Buffer.byteLength(largeText, 'utf8') <= 128 * 1024);

    const { payload, fragmentKey } = await encryptLinkClip(largeText);
    const createRes = await fetch(`${srv.baseUrl}/api/clips`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...payload, ttlSeconds: 600, burnAfterRead: true }),
    });
    assert.equal(createRes.status, 201);
    const { id } = await createRes.json();

    const claimRes = await fetch(`${srv.baseUrl}/api/clips/${id}/claim`, {
      method: 'POST',
      headers: { 'X-Clipboard-Claim': '1' },
    });
    assert.equal(claimRes.status, 200);
    const claimed = await claimRes.json();
    const decrypted = await decryptLinkClip(claimed, fragmentKey);
    assert.equal(decrypted, largeText);
  } finally {
    await srv.close();
  }
});

test('Chunked streaming DoS (>256 KB without Content-Length) is rejected with 413', async () => {
  const srv = await startServer();
  try {
    const status = await new Promise((resolve, reject) => {
      const req = http.request(
        {
          hostname: '127.0.0.1',
          port: srv.port,
          path: '/api/clips',
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Transfer-Encoding': 'chunked',
          },
        },
        (res) => {
          res.resume();
          res.on('end', () => resolve(res.statusCode));
        },
      );
      req.on('error', (err) => {
        // ECONNRESET/EPIPE may happen if server responds 413 early; ignore only if status already received
        reject(err);
      });
      req.write('{"ciphertext":"');
      const chunk = 'A'.repeat(32_768);
      for (let i = 0; i < 10; i++) {
        req.write(chunk);
      }
      req.end('"}');
    });
    assert.equal(status, 413);
  } finally {
    await srv.close();
  }
});

test('Cross-mode AAD separation: link ciphertext cannot decrypt under code mode and vice-versa', async () => {
  const { payload: linkPayload, fragmentKey } = await encryptLinkClip('secret');
  const { payload: codePayload, shortCode } = await encryptCodeClip('secret');

  await assert.rejects(() => decryptCodeClip(linkPayload, shortCode));
  await assert.rejects(() => decryptLinkClip(codePayload, fragmentKey));
});

test('Spoofed X-Forwarded-For headers do NOT bypass rate limits when trustProxy is false', async () => {
  const srv = await startServer({
    trustProxy: false,
    rateLimits: {
      create: { windowMs: 60_000, maxRequests: 2 },
    },
  });
  try {
    const { payload } = await encryptLinkClip('rate limit test');
    const body = JSON.stringify({ ...payload, ttlSeconds: 300, burnAfterRead: true });

    const r1 = await fetch(`${srv.baseUrl}/api/clips`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '10.0.0.1' },
      body,
    });
    assert.equal(r1.status, 201);

    const r2 = await fetch(`${srv.baseUrl}/api/clips`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '10.0.0.2' },
      body,
    });
    assert.equal(r2.status, 201);

    // 3rd request with brand-new spoofed X-Forwarded-For MUST still be blocked!
    const r3 = await fetch(`${srv.baseUrl}/api/clips`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '10.0.0.3' },
      body,
    });
    assert.equal(r3.status, 429);
    assert.ok(Number(r3.headers.get('retry-after')) >= 1);
  } finally {
    await srv.close();
  }
});

test('HSTS header is sent behind HTTPS proxy, omitted over plain HTTP, and suppressible for self-signed LAN TLS', async () => {
  const srv = await startServer();
  const selfSignedSrv = await startServer({ enableHsts: false });
  try {
    const plain = await fetch(`${srv.baseUrl}/api/health`);
    assert.equal(plain.headers.get('strict-transport-security'), null);

    const tls = await fetch(`${srv.baseUrl}/api/health`, {
      headers: { 'X-Forwarded-Proto': 'https' },
    });
    assert.match(tls.headers.get('strict-transport-security'), /max-age=63072000/);

    const lanSelfSigned = await fetch(`${selfSignedSrv.baseUrl}/api/health`, {
      headers: { 'X-Forwarded-Proto': 'https' },
    });
    assert.equal(lanSelfSigned.headers.get('strict-transport-security'), null);
  } finally {
    await srv.close();
    await selfSignedSrv.close();
  }
});

test('HTTP method enforcement returns 405 with Allow header on wrong verbs', async () => {
  const srv = await startServer();
  try {
    const checks = [
      ['GET', '/api/clips', 'POST'],
      ['POST', '/api/health', 'GET, HEAD'],
      ['GET', '/api/clips/AbCdEf1234567890123456/claim', 'POST'],
      ['POST', '/api/clips/AbCdEf1234567890123456/meta', 'GET'],
      ['PUT', '/api/clips/AbCdEf1234567890123456', 'DELETE'],
      ['GET', '/api/codes/meta', 'POST'],
      ['GET', '/api/codes/claim', 'POST'],
    ];
    for (const [method, endpoint, expectedAllow] of checks) {
      const res = await fetch(`${srv.baseUrl}${endpoint}`, { method });
      assert.equal(res.status, 405, `Expected 405 for ${method} ${endpoint}`);
      assert.equal(res.headers.get('allow'), expectedAllow);
    }
  } finally {
    await srv.close();
  }
});

test('Duplicate lookupHash returns 409 Conflict instead of 500', async () => {
  const srv = await startServer();
  try {
    const { payload } = await encryptCodeClip('duplicate code test');
    const body = JSON.stringify({ ...payload, ttlSeconds: 300, burnAfterRead: true });

    const r1 = await fetch(`${srv.baseUrl}/api/clips`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body,
    });
    assert.equal(r1.status, 201);

    const r2 = await fetch(`${srv.baseUrl}/api/clips`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body,
    });
    assert.equal(r2.status, 409);
  } finally {
    await srv.close();
  }
});

test('Unlimited-reads clip allows repeated claims until expiry and has no DELETE existence oracle', async () => {
  let now = 1_700_000_000_000;
  const srv = await startServer({ clock: () => now });
  try {
    const { payload } = await encryptLinkClip('reusable snippet');
    const createRes = await fetch(`${srv.baseUrl}/api/clips`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...payload, ttlSeconds: 120, burnAfterRead: false, maxViews: null }),
    });
    assert.equal(createRes.status, 201);
    const { id } = await createRes.json();

    for (let i = 0; i < 5; i++) {
      const res = await fetch(`${srv.baseUrl}/api/clips/${id}/claim`, {
        method: 'POST',
        headers: { 'X-Clipboard-Claim': '1' },
      });
      assert.equal(res.status, 200);
      const data = await res.json();
      assert.equal(data.burned, false);
      assert.equal(data.remainingViews, null);
    }

    // DELETE oracle check: wrong token on real clip vs non-existent clip return identical status & error
    const fakeToken = 'B'.repeat(32);
    const delRealWrong = await fetch(`${srv.baseUrl}/api/clips/${id}`, {
      method: 'DELETE',
      headers: { 'X-Delete-Token': fakeToken },
    });
    const delMissing = await fetch(`${srv.baseUrl}/api/clips/${'C'.repeat(22)}`, {
      method: 'DELETE',
      headers: { 'X-Delete-Token': fakeToken },
    });
    assert.equal(delRealWrong.status, 403);
    assert.equal(delMissing.status, 403);
    assert.deepEqual(await delRealWrong.json(), await delMissing.json());

    // Missing DELETE token -> 401
    const delNoToken = await fetch(`${srv.baseUrl}/api/clips/${id}`, { method: 'DELETE' });
    assert.equal(delNoToken.status, 401);

    // After expiry -> 404
    now += 121_000;
    const expired = await fetch(`${srv.baseUrl}/api/clips/${id}/claim`, {
      method: 'POST',
      headers: { 'X-Clipboard-Claim': '1' },
    });
    assert.equal(expired.status, 404);
  } finally {
    await srv.close();
  }
});

test('SQLite file persistence with WAL mode and secure_delete=ON survives restart', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'online-clipboard-test-'));
  const dbPath = path.join(tmpDir, 'test.sqlite');
  try {
    const store1 = new ClipStore(dbPath);
    const journalMode = store1.db.prepare('PRAGMA journal_mode').get();
    const secureDelete = store1.db.prepare('PRAGMA secure_delete').get();
    assert.equal(String(journalMode.journal_mode).toLowerCase(), 'wal');
    assert.equal(Number(secureDelete.secure_delete), 1);

    const created = store1.create({
      version: 'online-clipboard-v1',
      accessMode: 'link',
      lookupHash: null,
      ciphertext: 'AAAAAAAAAAAAAAAAAAAAAA',
      iv: 'AAAAAAAAAAAAAAAA',
      salt: null,
      kdfIterations: null,
      hasPassphrase: false,
      ttlSeconds: 3600,
      burnAfterRead: true,
      maxViews: 1,
    });
    store1.close();

    // Reopen fresh instance simulating server restart
    const store2 = new ClipStore(dbPath);
    const claimed = store2.claimById(created.id);
    assert.ok(claimed);
    assert.equal(claimed.burned, true);
    assert.equal(store2.claimById(created.id), null);
    store2.close();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Built Vue 3 SPA and hashed Vite assets serve cleanly with zero external URLs and valid QR encoding', async () => {
  const srv = await startServer();
  try {
    const rootRes = await fetch(`${srv.baseUrl}/`);
    assert.equal(rootRes.status, 200);
    assert.ok(rootRes.headers.get('content-type').startsWith('text/html'));
    const html = await rootRes.text();
    assert.ok(html.includes('<div id="app"></div>'));

    // Extract Vite hashed JS & CSS asset paths from built dist/index.html
    const assetRefs = [...html.matchAll(/(?:src|href)="(\/assets\/[^"]+)"/g)].map((m) => m[1]);
    assert.ok(assetRefs.length >= 2, 'Expected Vite JS and CSS bundle references in dist/index.html');

    for (const assetPath of assetRefs) {
      const res = await fetch(`${srv.baseUrl}${assetPath}`);
      assert.equal(res.status, 200, `Asset ${assetPath} failed`);
      const ct = res.headers.get('content-type');
      if (assetPath.endsWith('.js')) assert.ok(ct.startsWith('application/javascript'));
      if (assetPath.endsWith('.css')) assert.ok(ct.startsWith('text/css'));
      assert.ok(res.headers.get('cache-control').includes('immutable'));
    }

    // SPA clip route serves HTML shell without burning
    const clipPage = await fetch(`${srv.baseUrl}/c/AbCdEf1234567890123456`);
    assert.equal(clipPage.status, 200);
    assert.ok(clipPage.headers.get('content-type').startsWith('text/html'));

    // Malformed / XSS path on /c/ does not reflect or return 200
    const xssPath = await fetch(`${srv.baseUrl}/c/%3Cscript%3Ealert(1)%3C%2Fscript%3E`);
    assert.equal(xssPath.status, 404);

    // Zero third-party external URLs in Vue frontend sources
    const sourceFiles = [
      'frontend/index.html',
      'frontend/src/styles.css',
      'frontend/src/App.vue',
      'frontend/src/components/SendPanel.vue',
      'frontend/src/components/ReceivePanel.vue',
      'frontend/src/components/ClaimPanel.vue',
      'frontend/src/components/QrCodeSvg.vue',
    ];
    for (const rel of sourceFiles) {
      const content = fs.readFileSync(path.join(projectRoot, rel), 'utf8');
      assert.doesNotMatch(content, /https?:\/\/(?!www\.w3\.org\/2000\/svg)/i, `Unexpected external URL in ${rel}`);
    }

    // HEAD requests work cleanly for health checks & static assets
    const headRoot = await fetch(`${srv.baseUrl}/`, { method: 'HEAD' });
    assert.equal(headRoot.status, 200);
    assert.equal(await headRoot.text(), '');
    const headHealth = await fetch(`${srv.baseUrl}/api/health`, { method: 'HEAD' });
    assert.equal(headHealth.status, 200);

    // Offline QR generator handles long zero-knowledge fragment URLs cleanly
    const longUrl = `https://clipboard.example.com/c/${'A'.repeat(22)}#${'B'.repeat(43)}`;
    const qr = qrcode(0, 'M');
    qr.addData(longUrl);
    qr.make();
    assert.ok(qr.getModuleCount() >= 25);
  } finally {
    await srv.close();
  }
});
