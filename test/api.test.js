import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createApp } from '../src/app.js';
import { ClipStore } from '../src/store.js';
import {
  encryptLinkClip,
  decryptLinkClip,
  encryptCodeClip,
  decryptCodeClip,
  computeLookupHash,
} from '../src/crypto-core.js';

async function startTestServer(options = {}) {
  const store = options.store ?? new ClipStore(':memory:', { clock: options.clock });
  const handler = createApp({ store, ...options });
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  return {
    baseUrl,
    store,
    async close() {
      await new Promise((resolve) => server.close(resolve));
      store.close();
    },
  };
}

test('End-to-end PC-A -> PC-B Secure Link flow (zero-knowledge + burn-after-read)', async () => {
  const srv = await startTestServer();
  try {
    const plaintext = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey user@pc-a\nLine 2: 日本語 🚀';
    const { payload, fragmentKey } = await encryptLinkClip(plaintext, 's3cr3t!');

    // PC-A creates encrypted clip
    const createRes = await fetch(`${srv.baseUrl}/api/clips`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...payload, ttlSeconds: 600, burnAfterRead: true }),
    });
    assert.equal(createRes.status, 201);
    const created = await createRes.json();
    assert.ok(created.id);
    assert.ok(created.deleteToken);

    // Zero-knowledge assertion: server DB has zero plaintext and zero fragmentKey
    const rawRow = srv.store.db.prepare('SELECT * FROM clips WHERE id = ?').get(created.id);
    assert.ok(rawRow);
    const rowJson = JSON.stringify(rawRow);
    assert.ok(!rowJson.includes('ssh-ed25519'));
    assert.ok(!rowJson.includes('s3cr3t!'));
    assert.ok(!rowJson.includes(fragmentKey));

    // Link preview bots (Slack/Telegram/Discord) prefetching GET /c/:id and /meta MUST NOT burn the clip
    for (const ua of ['Slackbot-LinkExpanding 1.0', 'TelegramBot', 'Discordbot/2.0']) {
      const pageRes = await fetch(`${srv.baseUrl}/c/${created.id}`, {
        headers: { 'User-Agent': ua },
      });
      assert.equal(pageRes.status, 200);
      const metaRes = await fetch(`${srv.baseUrl}/api/clips/${created.id}/meta`, {
        headers: { 'User-Agent': ua },
      });
      assert.equal(metaRes.status, 200);
      const meta = await metaRes.json();
      assert.equal(meta.exists, true);
      assert.equal(meta.burnAfterRead, true);
      assert.equal(meta.hasPassphrase, true);
      assert.equal(meta.remainingViews, 1);
    }

    // PC-B explicitly claims clip
    const claimRes = await fetch(`${srv.baseUrl}/api/clips/${created.id}/claim`, {
      method: 'POST',
      headers: { 'X-ClipVault-Claim': '1' },
    });
    assert.equal(claimRes.status, 200);
    const claimed = await claimRes.json();
    assert.equal(claimed.burned, true);
    assert.equal(claimed.remainingViews, 0);

    // PC-B decrypts locally
    const decrypted = await decryptLinkClip(claimed, fragmentKey, 's3cr3t!');
    assert.equal(decrypted, plaintext);

    // Subsequent claim returns 404 (burned)
    const secondClaim = await fetch(`${srv.baseUrl}/api/clips/${created.id}/claim`, {
      method: 'POST',
      headers: { 'X-ClipVault-Claim': '1' },
    });
    assert.equal(secondClaim.status, 404);
  } finally {
    await srv.close();
  }
});

test('End-to-end PC-A -> PC-B Quick Short Code flow', async () => {
  const srv = await startTestServer();
  try {
    const plaintext = 'https://internal.example.com/deploy?env=staging&token=abc123';
    const { payload, shortCode } = await encryptCodeClip(plaintext);

    const createRes = await fetch(`${srv.baseUrl}/api/clips`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...payload, ttlSeconds: 600, burnAfterRead: true }),
    });
    assert.equal(createRes.status, 201);

    // PC-B types the 8-char code (even lowercase without hyphen), computes lookupHash locally
    const pcBHash = await computeLookupHash(shortCode.toLowerCase().replace('-', ''));

    // Check meta first (does NOT burn)
    const metaRes = await fetch(`${srv.baseUrl}/api/codes/meta`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ lookupHash: pcBHash }),
    });
    assert.equal(metaRes.status, 200);
    const meta = await metaRes.json();
    assert.equal(meta.exists, true);
    assert.equal(meta.burnAfterRead, true);

    // Claim via lookupHash
    const claimRes = await fetch(`${srv.baseUrl}/api/codes/claim`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-ClipVault-Claim': '1',
      },
      body: JSON.stringify({ lookupHash: pcBHash }),
    });
    assert.equal(claimRes.status, 200);
    const claimed = await claimRes.json();
    const decrypted = await decryptCodeClip(claimed, shortCode);
    assert.equal(decrypted, plaintext);

    // Burned after claim
    const retryRes = await fetch(`${srv.baseUrl}/api/codes/claim`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-ClipVault-Claim': '1',
      },
      body: JSON.stringify({ lookupHash: pcBHash }),
    });
    assert.equal(retryRes.status, 404);
  } finally {
    await srv.close();
  }
});

test('Burn-after-read concurrency race test: 25 parallel claims yield EXACTLY ONE 200 OK', async () => {
  const srv = await startTestServer();
  try {
    const { payload } = await encryptLinkClip('single-use atomic secret');
    const createRes = await fetch(`${srv.baseUrl}/api/clips`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...payload, ttlSeconds: 600, burnAfterRead: true }),
    });
    const { id } = await createRes.json();

    const results = await Promise.all(
      Array.from({ length: 25 }, () =>
        fetch(`${srv.baseUrl}/api/clips/${id}/claim`, {
          method: 'POST',
          headers: { 'X-ClipVault-Claim': '1' },
        }),
      ),
    );

    const okCount = results.filter((r) => r.status === 200).length;
    const notFoundCount = results.filter((r) => r.status === 404).length;
    assert.equal(okCount, 1);
    assert.equal(notFoundCount, 24);
  } finally {
    await srv.close();
  }
});

test('Multi-view clip honors maxViews and manual DELETE with deleteToken', async () => {
  const srv = await startTestServer();
  try {
    const { payload } = await encryptLinkClip('multi-view snippet');
    const createRes = await fetch(`${srv.baseUrl}/api/clips`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...payload, ttlSeconds: 600, burnAfterRead: false, maxViews: 3 }),
    });
    const { id, deleteToken } = await createRes.json();

    const r1 = await fetch(`${srv.baseUrl}/api/clips/${id}/claim`, {
      method: 'POST',
      headers: { 'X-ClipVault-Claim': '1' },
    });
    assert.equal(r1.status, 200);
    assert.equal((await r1.json()).remainingViews, 2);

    // Wrong delete token rejected
    const badDel = await fetch(`${srv.baseUrl}/api/clips/${id}`, {
      method: 'DELETE',
      headers: { 'X-Delete-Token': 'A'.repeat(32) },
    });
    assert.equal(badDel.status, 403);

    // Correct delete token deletes immediately
    const goodDel = await fetch(`${srv.baseUrl}/api/clips/${id}`, {
      method: 'DELETE',
      headers: { 'X-Delete-Token': deleteToken },
    });
    assert.equal(goodDel.status, 200);

    // Clip is gone
    const afterDel = await fetch(`${srv.baseUrl}/api/clips/${id}/meta`);
    assert.equal(afterDel.status, 404);
  } finally {
    await srv.close();
  }
});

test('Expired clip returns 404 on both meta and claim', async () => {
  let now = 1_700_000_000_000;
  const srv = await startTestServer({ clock: () => now });
  try {
    const { payload } = await encryptLinkClip('ephemeral text');
    const createRes = await fetch(`${srv.baseUrl}/api/clips`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...payload, ttlSeconds: 60, burnAfterRead: false, maxViews: 5 }),
    });
    const { id } = await createRes.json();

    now += 61_000;
    const metaRes = await fetch(`${srv.baseUrl}/api/clips/${id}/meta`);
    assert.equal(metaRes.status, 404);

    const claimRes = await fetch(`${srv.baseUrl}/api/clips/${id}/claim`, {
      method: 'POST',
      headers: { 'X-ClipVault-Claim': '1' },
    });
    assert.equal(claimRes.status, 404);
  } finally {
    await srv.close();
  }
});
