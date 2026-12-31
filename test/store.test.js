import test from 'node:test';
import assert from 'node:assert/strict';
import { ClipStore } from '../backend/store.js';

function sampleClip(overrides = {}) {
  return {
    version: 'online-clipboard-v1',
    accessMode: 'link',
    lookupHash: null,
    ciphertext: 'ZW5jcnlwdGVkLWNpcGhlcnRleHQtYmxvYg',
    iv: 'AAAAAAAAAAAAAAAA',
    salt: null,
    kdfIterations: null,
    hasPassphrase: false,
    ttlSeconds: 600,
    burnAfterRead: true,
    maxViews: 1,
    ...overrides,
  };
}

test('ClipStore creates clip with high-entropy ID and deleteToken, and getMeta does NOT burn it', () => {
  let now = 1_700_000_000_000;
  const store = new ClipStore(':memory:', { clock: () => now });

  const created = store.create(sampleClip());
  assert.ok(created.id.length >= 22);
  assert.ok(created.deleteToken.length >= 32);
  assert.equal(created.expiresAt, now + 600_000);

  // Repeated meta calls never burn or increment views
  const m1 = store.getMeta(created.id);
  const m2 = store.getMeta(created.id);
  assert.equal(m1.exists, true);
  assert.equal(m1.burnAfterRead, true);
  assert.equal(m1.remainingViews, 1);
  assert.equal(m2.remainingViews, 1);

  store.close();
});

test('ClipStore burn-after-read returns ciphertext exactly once and hard-deletes record', () => {
  let now = 1_700_000_000_000;
  const store = new ClipStore(':memory:', { clock: () => now });

  const created = store.create(sampleClip({ burnAfterRead: true, maxViews: 1 }));
  const first = store.claimById(created.id);
  assert.ok(first);
  assert.equal(first.ciphertext, 'ZW5jcnlwdGVkLWNpcGhlcnRleHQtYmxvYg');
  assert.equal(first.burned, true);
  assert.equal(first.remainingViews, 0);

  // Second claim fails; meta also shows gone
  assert.equal(store.claimById(created.id), null);
  assert.equal(store.getMeta(created.id), null);

  store.close();
});

test('ClipStore respects maxViews > 1 and deletes once views reach maxViews', () => {
  let now = 1_700_000_000_000;
  const store = new ClipStore(':memory:', { clock: () => now });

  const created = store.create(sampleClip({ burnAfterRead: false, maxViews: 2 }));
  const v1 = store.claimById(created.id);
  assert.equal(v1.remainingViews, 1);
  assert.equal(v1.burned, false);

  const v2 = store.claimById(created.id);
  assert.equal(v2.remainingViews, 0);
  assert.equal(v2.burned, true);

  assert.equal(store.claimById(created.id), null);
  store.close();
});

test('ClipStore never returns expired clips and purges untouched expired clips on sweep', () => {
  let now = 1_700_000_000_000;
  const store = new ClipStore(':memory:', { clock: () => now });

  const c1 = store.create(sampleClip({ ttlSeconds: 60 }));
  store.create(sampleClip({ ttlSeconds: 60 })); // untouched clip
  now += 60_001;

  // Reading c1 returns null and eagerly cleans c1
  assert.equal(store.getMeta(c1.id), null);
  assert.equal(store.claimById(c1.id), null);

  // Untouched expired clip is purged by sweep
  const purged = store.purgeExpired();
  assert.equal(purged, 1);
  assert.equal(store.purgeExpired(), 0);
  store.close();
});

test('ClipStore supports lookupHash retrieval for short-code clips', () => {
  let now = 1_700_000_000_000;
  const store = new ClipStore(':memory:', { clock: () => now });

  const hash = 'f'.repeat(64);
  const created = store.create(
    sampleClip({
      accessMode: 'code',
      lookupHash: hash,
      salt: 'AAAAAAAAAAAAAAAAAAAAAA',
      kdfIterations: 310000,
    }),
  );

  const meta = store.getMetaByLookupHash(hash);
  assert.equal(meta.id, created.id);
  assert.equal(meta.burnAfterRead, true);

  const claimed = store.claimByLookupHash(hash);
  assert.equal(claimed.id, created.id);
  assert.equal(claimed.ciphertext, 'ZW5jcnlwdGVkLWNpcGhlcnRleHQtYmxvYg');

  // Burned after claim
  assert.equal(store.claimByLookupHash(hash), null);
  store.close();
});

test('ClipStore manual delete requires matching deleteToken (constant-time verified)', () => {
  const store = new ClipStore(':memory:');
  const created = store.create(sampleClip({ burnAfterRead: false, maxViews: 10 }));

  assert.equal(store.deleteByToken(created.id, 'wrong-token'), false);
  assert.ok(store.getMeta(created.id));

  assert.equal(store.deleteByToken(created.id, created.deleteToken), true);
  assert.equal(store.getMeta(created.id), null);
  assert.equal(store.deleteByToken(created.id, created.deleteToken), false);
  store.close();
});
