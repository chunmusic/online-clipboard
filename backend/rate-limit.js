export class RateLimiter {
  constructor({
    windowMs = 60_000,
    maxRequests = 30,
    maxConsecutiveFailures = 0,
    lockoutMs = 0,
    maxKeys = 10_000,
    clock = () => Date.now(),
  } = {}) {
    this.windowMs = windowMs;
    this.maxRequests = maxRequests;
    this.maxConsecutiveFailures = maxConsecutiveFailures;
    this.lockoutMs = lockoutMs;
    this.maxKeys = maxKeys;
    this.clock = clock;
    this.buckets = new Map();
  }

  #getBucket(key, now) {
    let bucket = this.buckets.get(key);
    if (!bucket) {
      if (this.buckets.size >= this.maxKeys) {
        this.prune(now);
        if (this.buckets.size >= this.maxKeys) {
          const oldestKey = this.buckets.keys().next().value;
          if (oldestKey !== undefined) this.buckets.delete(oldestKey);
        }
      }
      bucket = { timestamps: [], consecutiveFailures: 0, lockedUntil: 0 };
      this.buckets.set(key, bucket);
    }
    return bucket;
  }

  check(key) {
    const now = this.clock();
    const bucket = this.#getBucket(key, now);

    if (bucket.lockedUntil > now) {
      return {
        allowed: false,
        retryAfterSeconds: Math.max(1, Math.ceil((bucket.lockedUntil - now) / 1000)),
      };
    }
    if (bucket.lockedUntil !== 0 && bucket.lockedUntil <= now) {
      bucket.lockedUntil = 0;
      bucket.consecutiveFailures = 0;
    }

    const cutoff = now - this.windowMs;
    while (bucket.timestamps.length > 0 && bucket.timestamps[0] <= cutoff) {
      bucket.timestamps.shift();
    }

    if (bucket.timestamps.length >= this.maxRequests) {
      const oldest = bucket.timestamps[0];
      const retryMs = Math.max(1000, oldest + this.windowMs - now);
      return {
        allowed: false,
        retryAfterSeconds: Math.ceil(retryMs / 1000),
      };
    }

    bucket.timestamps.push(now);
    return { allowed: true, retryAfterSeconds: 0 };
  }

  recordFailure(key) {
    if (this.maxConsecutiveFailures <= 0) return;
    const now = this.clock();
    const bucket = this.#getBucket(key, now);
    bucket.consecutiveFailures += 1;
    if (bucket.consecutiveFailures >= this.maxConsecutiveFailures) {
      bucket.lockedUntil = now + this.lockoutMs;
    }
  }

  recordSuccess(key) {
    const bucket = this.buckets.get(key);
    if (bucket) {
      bucket.consecutiveFailures = 0;
      bucket.lockedUntil = 0;
    }
  }

  prune(now = this.clock()) {
    const cutoff = now - this.windowMs;
    for (const [key, bucket] of this.buckets.entries()) {
      while (bucket.timestamps.length > 0 && bucket.timestamps[0] <= cutoff) {
        bucket.timestamps.shift();
      }
      if (bucket.timestamps.length === 0 && bucket.lockedUntil <= now && bucket.consecutiveFailures === 0) {
        this.buckets.delete(key);
      }
    }
  }
}
