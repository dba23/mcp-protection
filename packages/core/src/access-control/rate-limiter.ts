import type { Policy } from "../types.js";

interface Bucket {
  tokens: number;
  lastRefill: number;
}

export class RateLimiter {
  private readonly requestsPerMinute: number;
  private readonly buckets: Map<string, Bucket> = new Map();

  constructor(policy: Policy) {
    this.requestsPerMinute = policy.rateLimit?.requestsPerMinute ?? Infinity;
  }

  /**
   * Returns true if the request is allowed (token consumed).
   * Returns false if the client has exceeded its rate limit.
   */
  allow(clientId: string): boolean {
    if (!isFinite(this.requestsPerMinute)) return true;

    const now = Date.now();
    const bucket = this.getOrCreateBucket(clientId, now);

    this.refill(bucket, now);

    if (bucket.tokens >= 1) {
      bucket.tokens -= 1;
      return true;
    }

    return false;
  }

  /** Returns remaining tokens for a client without consuming any. */
  remaining(clientId: string): number {
    if (!isFinite(this.requestsPerMinute)) return Infinity;
    const now = Date.now();
    const bucket = this.getOrCreateBucket(clientId, now);
    this.refill(bucket, now);
    return Math.floor(bucket.tokens);
  }

  private getOrCreateBucket(clientId: string, now: number): Bucket {
    let bucket = this.buckets.get(clientId);
    if (!bucket) {
      bucket = { tokens: this.requestsPerMinute, lastRefill: now };
      this.buckets.set(clientId, bucket);
    }
    return bucket;
  }

  private refill(bucket: Bucket, now: number): void {
    const elapsedMs = now - bucket.lastRefill;
    const tokensToAdd = (elapsedMs / 60_000) * this.requestsPerMinute;
    bucket.tokens = Math.min(
      this.requestsPerMinute,
      bucket.tokens + tokensToAdd
    );
    bucket.lastRefill = now;
  }

  /** Remove stale buckets to prevent unbounded memory growth. */
  purgeStale(maxAgeMs = 10 * 60 * 1000): void {
    const now = Date.now();
    for (const [id, bucket] of this.buckets) {
      if (now - bucket.lastRefill > maxAgeMs) {
        this.buckets.delete(id);
      }
    }
  }
}
