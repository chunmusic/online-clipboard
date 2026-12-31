import test from 'node:test';
import assert from 'node:assert/strict';
import { RateLimiter } from '../backend/rate-limit.js';

test('RateLimiter allows requests up to limit and blocks excess with retryAfterSeconds', () => {
  let now = 1_000_000;
  const limiter = new RateLimiter({
    windowMs: 60_000,
    maxRequests: 3,
    clock: () => now,
  });

  assert.equal(limiter.check('1.2.3.4').allowed, true);
  assert.equal(limiter.check('1.2.3.4').allowed, true);
  assert.equal(limiter.check('1.2.3.4').allowed, true);

  const blocked = limiter.check('1.2.3.4');
  assert.equal(blocked.allowed, false);
  assert.ok(blocked.retryAfterSeconds >= 1 && blocked.retryAfterSeconds <= 60);

  // Different IP is isolated
  assert.equal(limiter.check('5.6.7.8').allowed, true);

  // After window elapses, requests are allowed again
  now += 61_000;
  assert.equal(limiter.check('1.2.3.4').allowed, true);
});

test('RateLimiter triggers cooldown lockout after consecutive failed attempts', () => {
  let now = 2_000_000;
  const limiter = new RateLimiter({
    windowMs: 60_000,
    maxRequests: 20,
    maxConsecutiveFailures: 3,
    lockoutMs: 120_000,
    clock: () => now,
  });

  assert.equal(limiter.check('9.9.9.9').allowed, true);
  limiter.recordFailure('9.9.9.9');
  limiter.recordFailure('9.9.9.9');
  assert.equal(limiter.check('9.9.9.9').allowed, true);

  limiter.recordFailure('9.9.9.9'); // 3rd consecutive failure -> locked!
  const locked = limiter.check('9.9.9.9');
  assert.equal(locked.allowed, false);
  assert.ok(locked.retryAfterSeconds >= 119);

  // Still locked before lockout expires
  now += 60_000;
  assert.equal(limiter.check('9.9.9.9').allowed, false);

  // Unlocked after lockout expires
  now += 61_000;
  assert.equal(limiter.check('9.9.9.9').allowed, true);
});

test('recordSuccess resets consecutive failure counter', () => {
  const limiter = new RateLimiter({
    windowMs: 60_000,
    maxRequests: 20,
    maxConsecutiveFailures: 3,
    lockoutMs: 120_000,
  });

  limiter.recordFailure('10.0.0.1');
  limiter.recordFailure('10.0.0.1');
  limiter.recordSuccess('10.0.0.1');
  limiter.recordFailure('10.0.0.1');
  limiter.recordFailure('10.0.0.1');

  assert.equal(limiter.check('10.0.0.1').allowed, true);
});
