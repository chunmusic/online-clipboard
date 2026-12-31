import test from 'node:test';
import assert from 'node:assert/strict';
import {
  PROTOCOL_VERSION,
  PBKDF2_ITERATIONS,
  generateKeyBytes,
  generateShortCode,
  normalizeShortCode,
  computeLookupHash,
  encryptLinkClip,
  decryptLinkClip,
  encryptCodeClip,
  decryptCodeClip,
  bytesToBase64Url,
  base64UrlToBytes,
} from '../src/crypto-core.js';

test('base64url round-trip preserves arbitrary bytes without +, /, or =', () => {
  const bytes = new Uint8Array([0, 1, 2, 251, 252, 253, 254, 255]);
  const encoded = bytesToBase64Url(bytes);
  assert.doesNotMatch(encoded, /[+/=]/);
  const decoded = base64UrlToBytes(encoded);
  assert.deepEqual(decoded, bytes);
});

test('generateKeyBytes returns 32 random bytes (256-bit key)', () => {
  const k1 = generateKeyBytes();
  const k2 = generateKeyBytes();
  assert.equal(k1.length, 32);
  assert.equal(k2.length, 32);
  assert.notDeepEqual(k1, k2);
});

test('generateShortCode produces unambiguous XXXX-YYYY format (no 0/O/1/I/L)', () => {
  for (let i = 0; i < 50; i++) {
    const code = generateShortCode();
    assert.match(code, /^[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{4}-[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{4}$/);
    assert.doesNotMatch(code, /[0O1IL]/);
  }
});

test('normalizeShortCode strips whitespace/hyphens and uppercases consistently', () => {
  assert.equal(normalizeShortCode(' k7m9 - p4x2 '), 'K7M9P4X2');
  assert.equal(normalizeShortCode('k7m9p4x2'), 'K7M9P4X2');
});

test('computeLookupHash is deterministic for equivalent codes and differs from plaintext code', async () => {
  const h1 = await computeLookupHash('K7M9-P4X2');
  const h2 = await computeLookupHash('k7m9p4x2');
  const h3 = await computeLookupHash('K7M9-P4X3');
  assert.equal(h1, h2);
  assert.notEqual(h1, h3);
  assert.equal(h1.length, 64); // hex SHA-256
  assert.ok(!h1.includes('K7M9'));
});

test('encryptLinkClip & decryptLinkClip round-trip Unicode, emoji, code, and XSS payloads', async () => {
  const secret = 'Hello PC 2! 🚀 <script>alert("xss")</script>\nLine 2\t日本語\nSELECT * FROM users;';
  const { payload, fragmentKey } = await encryptLinkClip(secret);

  assert.equal(payload.version, PROTOCOL_VERSION);
  assert.equal(payload.hasPassphrase, false);
  assert.equal(base64UrlToBytes(payload.iv).length, 12);
  assert.ok(!payload.ciphertext.includes('Hello PC 2'));
  assert.ok(!payload.ciphertext.includes('script'));

  const decrypted = await decryptLinkClip(payload, fragmentKey);
  assert.equal(decrypted, secret);
});

test('encryptLinkClip with passphrase requires BOTH fragmentKey and exact passphrase', async () => {
  const secret = 'API_KEY=sk_live_987654321';
  const { payload, fragmentKey } = await encryptLinkClip(secret, 'correct-horse-battery');

  assert.equal(payload.hasPassphrase, true);
  assert.equal(payload.kdfIterations, PBKDF2_ITERATIONS);
  assert.equal(base64UrlToBytes(payload.salt).length, 16);

  // Wrong passphrase fails
  await assert.rejects(
    () => decryptLinkClip(payload, fragmentKey, 'wrong-passphrase'),
  );

  // Empty passphrase fails
  await assert.rejects(
    () => decryptLinkClip(payload, fragmentKey, ''),
  );

  // Wrong fragment key fails even with right passphrase
  const wrongKey = bytesToBase64Url(generateKeyBytes());
  await assert.rejects(
    () => decryptLinkClip(payload, wrongKey, 'correct-horse-battery'),
  );

  // Correct key + passphrase succeeds
  const decrypted = await decryptLinkClip(payload, fragmentKey, 'correct-horse-battery');
  assert.equal(decrypted, secret);
});

test('decryptLinkClip rejects tampered ciphertext or tampered IV (AES-GCM integrity)', async () => {
  const { payload, fragmentKey } = await encryptLinkClip('integrity test');

  const rawCipher = base64UrlToBytes(payload.ciphertext);
  rawCipher[0] ^= 0xff;
  const tamperedCipher = { ...payload, ciphertext: bytesToBase64Url(rawCipher) };
  await assert.rejects(() => decryptLinkClip(tamperedCipher, fragmentKey));

  const rawIv = base64UrlToBytes(payload.iv);
  rawIv[0] ^= 0x01;
  const tamperedIv = { ...payload, iv: bytesToBase64Url(rawIv) };
  await assert.rejects(() => decryptLinkClip(tamperedIv, fragmentKey));
});

test('encryptCodeClip & decryptCodeClip round-trip with short code and optional passphrase', async () => {
  const secret = 'Copy this token across PCs: 42-alpha-bravo';
  const { payload, shortCode, lookupHash } = await encryptCodeClip(secret, 'my-pin');

  assert.match(shortCode, /^[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{4}-[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{4}$/);
  assert.equal(lookupHash, await computeLookupHash(shortCode));
  assert.equal(payload.hasPassphrase, true);
  assert.equal(payload.kdfIterations, PBKDF2_ITERATIONS);

  // Works with lowercase / no hyphen formatting
  const decrypted = await decryptCodeClip(payload, shortCode.toLowerCase().replace('-', ''), 'my-pin');
  assert.equal(decrypted, secret);

  // Fails with wrong short code
  await assert.rejects(() => decryptCodeClip(payload, '2222-2222', 'my-pin'));

  // Fails with wrong passphrase
  await assert.rejects(() => decryptCodeClip(payload, shortCode, 'bad-pin'));
});

test('encrypting identical plaintext twice produces different IVs and ciphertexts (semantic security)', async () => {
  const a = await encryptLinkClip('same text');
  const b = await encryptLinkClip('same text');
  assert.notEqual(a.payload.iv, b.payload.iv);
  assert.notEqual(a.payload.ciphertext, b.payload.ciphertext);
  assert.notEqual(a.fragmentKey, b.fragmentKey);
});
