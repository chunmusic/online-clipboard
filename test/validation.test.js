import test from 'node:test';
import assert from 'node:assert/strict';
import {
  MAX_CIPHERTEXT_B64_LENGTH,
  MIN_TTL_SECONDS,
  MAX_TTL_SECONDS,
  validateCreateClipPayload,
  validateClipId,
  validateLookupHash,
} from '../backend/validation.js';

const validIv = 'AAAAAAAAAAAAAAAA'; // 12 zero bytes in base64url (16 chars)
const validSalt = 'AAAAAAAAAAAAAAAAAAAAAA'; // 16 zero bytes in base64url (22 chars)
const validCiphertext = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'; // >= 16 bytes auth tag

test('validateCreateClipPayload accepts a valid link-mode clip', () => {
  const result = validateCreateClipPayload({
    version: 'online-clipboard-v1',
    accessMode: 'link',
    ciphertext: validCiphertext,
    iv: validIv,
    hasPassphrase: false,
    ttlSeconds: 3600,
    burnAfterRead: true,
    maxViews: 1,
  });
  assert.equal(result.ok, true);
  assert.equal(result.value.accessMode, 'link');
  assert.equal(result.value.burnAfterRead, true);
  assert.equal(result.value.maxViews, 1);
});

test('validateCreateClipPayload accepts valid code-mode clip with lookupHash and salt', () => {
  const result = validateCreateClipPayload({
    version: 'online-clipboard-v1',
    accessMode: 'code',
    lookupHash: 'a'.repeat(64),
    ciphertext: validCiphertext,
    iv: validIv,
    salt: validSalt,
    kdfIterations: 310000,
    hasPassphrase: false,
    ttlSeconds: 600,
    burnAfterRead: true,
    maxViews: 1,
  });
  assert.equal(result.ok, true);
  assert.equal(result.value.lookupHash, 'a'.repeat(64));
});

test('validateCreateClipPayload rejects invalid IV length, invalid base64url, and oversized ciphertext', () => {
  assert.equal(
    validateCreateClipPayload({
      version: 'online-clipboard-v1',
      accessMode: 'link',
      ciphertext: validCiphertext,
      iv: 'short',
      ttlSeconds: 600,
    }).ok,
    false,
  );

  assert.equal(
    validateCreateClipPayload({
      version: 'online-clipboard-v1',
      accessMode: 'link',
      ciphertext: 'not+valid/base64url==',
      iv: validIv,
      ttlSeconds: 600,
    }).ok,
    false,
  );

  assert.equal(
    validateCreateClipPayload({
      version: 'online-clipboard-v1',
      accessMode: 'link',
      ciphertext: 'A'.repeat(MAX_CIPHERTEXT_B64_LENGTH + 1),
      iv: validIv,
      ttlSeconds: 600,
    }).ok,
    false,
  );
});

test('validateCreateClipPayload rejects out-of-range TTL and invalid maxViews', () => {
  assert.equal(
    validateCreateClipPayload({
      version: 'online-clipboard-v1',
      accessMode: 'link',
      ciphertext: validCiphertext,
      iv: validIv,
      ttlSeconds: MIN_TTL_SECONDS - 1,
    }).ok,
    false,
  );

  assert.equal(
    validateCreateClipPayload({
      version: 'online-clipboard-v1',
      accessMode: 'link',
      ciphertext: validCiphertext,
      iv: validIv,
      ttlSeconds: MAX_TTL_SECONDS + 1,
    }).ok,
    false,
  );

  assert.equal(
    validateCreateClipPayload({
      version: 'online-clipboard-v1',
      accessMode: 'link',
      ciphertext: validCiphertext,
      iv: validIv,
      ttlSeconds: 600,
      maxViews: 0,
    }).ok,
    false,
  );
});

test('validateCreateClipPayload rejects weak KDF iterations when salt/passphrase is present', () => {
  const res = validateCreateClipPayload({
    version: 'online-clipboard-v1',
    accessMode: 'link',
    ciphertext: validCiphertext,
    iv: validIv,
    salt: validSalt,
    kdfIterations: 1000, // too low!
    hasPassphrase: true,
    ttlSeconds: 600,
  });
  assert.equal(res.ok, false);
});

test('validateCreateClipPayload requires lookupHash & salt for code mode', () => {
  const res = validateCreateClipPayload({
    version: 'online-clipboard-v1',
    accessMode: 'code',
    ciphertext: validCiphertext,
    iv: validIv,
    ttlSeconds: 600,
  });
  assert.equal(res.ok, false);
});

test('validateClipId and validateLookupHash block traversal/injection strings', () => {
  assert.equal(validateClipId('AbCdEf123456_-GhIjKl90'), true);
  assert.equal(validateClipId('../etc/passwd'), false);
  assert.equal(validateClipId("'; DROP TABLE clips;--"), false);
  assert.equal(validateClipId('short'), false);

  assert.equal(validateLookupHash('0123456789abcdef'.repeat(4)), true);
  assert.equal(validateLookupHash('ZZZZ'.repeat(16)), false);
  assert.equal(validateLookupHash('abc'), false);
});
