import { getTelemetryProvider } from '../utils/telemetry.js';

/**
 * A simple in-memory Store for the rate limiter.
 */
export interface RateLimitStore {
  increment(key: string, amount?: number): Promise<number>;
  get(key: string): Promise<number | undefined>;
  reset(key: string): Promise<void>;
  setTTL(key: string, value: number, ttlMs: number): Promise<void>;
}

export class MemoryStore implements RateLimitStore {
  private readonly hits = new Map<string, { count: number; expires: number }>();
  private readonly gcInterval: NodeJS.Timeout;

  constructor(
    private readonly windowMs: number,
    private readonly maxKeys: number = 100_000,
  ) {
    // Run Garbage Collection every minute
    this.gcInterval = setInterval(() => this.gc(), 60000);
    // Ensure the timer doesn't keep the Node.js event loop alive
    /* v8 ignore next 3 */
    if (this.gcInterval.unref) {
      this.gcInterval.unref();
    }
  }

  private evictIfFull(key: string) {
    if (!this.hits.has(key) && this.hits.size >= this.maxKeys) {
      const oldestKey = this.hits.keys().next().value;
      if (oldestKey !== undefined) {
        this.hits.delete(oldestKey);
      }
    }
  }

  private gc() {
    const now = Date.now();
    for (const [key, hit] of this.hits.entries()) {
      if (now > hit.expires) {
        this.hits.delete(key);
      }
    }
  }

  async increment(key: string, amount: number = 1): Promise<number> {
    const now = Date.now();
    const hit = this.hits.get(key);

    if (!hit || now > hit.expires) {
      this.evictIfFull(key);
      this.hits.set(key, { count: amount, expires: now + this.windowMs });
      return amount;
    }

    hit.count += amount;
    return hit.count;
  }

  async get(key: string): Promise<number | undefined> {
    const hit = this.hits.get(key);
    if (!hit || Date.now() > hit.expires) return undefined;
    return hit.count;
  }

  async reset(key: string): Promise<void> {
    this.hits.delete(key);
  }

  async setTTL(key: string, value: number, ttlMs: number): Promise<void> {
    this.evictIfFull(key);
    this.hits.set(key, { count: value, expires: Date.now() + ttlMs });
  }

  // Cleanup method if needed
  destroy() {
    clearInterval(this.gcInterval);
  }
}

/**
 * Redis Store implementation for the rate limiter.
 * Expects a Redis-compatible client (e.g., from 'ioredis' or 'redis').
 */
/**
 * Minimal structural interface for a Redis-compatible client.
 *
 * This is intentionally narrow — it describes only the API surface that
 * `RedisStore` actually uses. Any client that satisfies this interface
 * (e.g. `ioredis`, `node-redis` v4) will work without importing their
 * types as a dependency.
 */
export interface RedisMultiChain {
  incrby(key: string, amount: number): RedisMultiChain;
  pttl(key: string): RedisMultiChain;
  exec(): Promise<Array<[error: Error | null, result: unknown]> | Array<unknown>>;
}

export interface RedisClientLike {
  multi(): RedisMultiChain;
  get(key: string): Promise<string | null>;
  del(key: string): Promise<number>;
  set(key: string, value: number | string, mode: 'PX', ttlMs: number): Promise<string | null>;
  pexpire(key: string, ttlMs: number): Promise<number>;
  /** Optional Lua script evaluator for atomic increment+expire (single round-trip). */
  eval?(script: string, numKeys: number, ...args: Array<string | number>): Promise<unknown>;
}

const ATOMIC_INCR_EXPIRE_LUA = `
local current = redis.call('INCRBY', KEYS[1], tonumber(ARGV[1]))
if current == tonumber(ARGV[1]) or redis.call('PTTL', KEYS[1]) == -1 then
  redis.call('PEXPIRE', KEYS[1], tonumber(ARGV[2]))
end
return current
`;

const unwrapRedisResult = (entry: unknown): unknown => {
  if (Array.isArray(entry)) {
    const [err, val] = entry;
    if (err) throw err instanceof Error ? err : new Error(String(err));
    return val;
  }
  return entry;
};

/**
 * Redis Store implementation for the rate limiter.
 * Accepts any `RedisClientLike`-compatible client (e.g. `ioredis`, `redis` v4).
 */
export class RedisStore implements RateLimitStore {
  constructor(
    private readonly redisClient: RedisClientLike,
    private readonly windowMs: number,
    private readonly prefix: string = 'rl:',
  ) {}

  async increment(key: string, amount: number = 1): Promise<number> {
    const prefixedKey = this.prefix + key;

    // Prefer atomic Lua script when the client supports `eval` (eliminates crash-between-commands TTL leak)
    if (typeof this.redisClient.eval === 'function') {
      const raw = await this.redisClient.eval(
        ATOMIC_INCR_EXPIRE_LUA,
        1,
        prefixedKey,
        amount,
        this.windowMs,
      );
      const count = Number.parseInt(String(raw), 10);
      if (!Number.isFinite(count)) {
        throw new TypeError('Mitigator: RedisStore received non-numeric count from eval.');
      }
      return count;
    }

    const multi = this.redisClient.multi();
    multi.incrby(prefixedKey, amount);
    multi.pttl(prefixedKey);
    const results = await multi.exec();

    // Supports both ioredis tuple format (`[[null, val], [null, ttl]]`) and node-redis v4 flat format (`[val, ttl]`)
    const count = Number.parseInt(String(unwrapRedisResult(results[0])), 10);
    const ttl = Number.parseInt(String(unwrapRedisResult(results[1])), 10);
    if (!Number.isFinite(count)) {
      throw new TypeError('Mitigator: RedisStore received non-numeric count from multi.exec().');
    }

    if (ttl === -1) {
      await this.redisClient.pexpire(prefixedKey, this.windowMs);
    }
    return count;
  }

  async get(key: string): Promise<number | undefined> {
    const val = await this.redisClient.get(this.prefix + key);
    return val ? Number.parseInt(val, 10) : undefined;
  }

  async reset(key: string): Promise<void> {
    await this.redisClient.del(this.prefix + key);
  }

  async setTTL(key: string, value: number, ttlMs: number): Promise<void> {
    const prefixedKey = this.prefix + key;
    await this.redisClient.set(prefixedKey, value, 'PX', ttlMs);
  }
}

/**
 * TokenBucket implementation for smooth rate limiting.
 */
export class TokenBucket {
  private readonly buckets = new Map<string, { tokens: number; lastRefill: number }>();

  constructor(
    private readonly capacity: number,
    private readonly refillRatePerSecond: number,
    private readonly maxKeys: number = 100_000,
  ) {}

  async consume(id: string, tokens: number = 1): Promise<boolean> {
    if (!Number.isFinite(tokens) || tokens <= 0) {
      throw new RangeError('Mitigator: TokenBucket tokens must be a positive number.');
    }
    const now = Date.now();
    let bucket = this.buckets.get(id);

    if (bucket) {
      const delta = Math.max(0, (now - bucket.lastRefill) / 1000);
      const refill = delta * this.refillRatePerSecond;
      bucket.tokens = Math.min(this.capacity, bucket.tokens + refill);
      bucket.lastRefill = now;
    } else {
      if (this.buckets.size >= this.maxKeys) {
        const oldestKey = this.buckets.keys().next().value;
        if (oldestKey !== undefined) this.buckets.delete(oldestKey);
      }
      bucket = { tokens: this.capacity, lastRefill: now };
      this.buckets.set(id, bucket);
    }

    if (bucket.tokens >= tokens) {
      bucket.tokens -= tokens;
      return true;
    }

    return false;
  }
}

/**
 * Adaptive RateLimiter implementation with Global Kill-Switch and IR Hook support.
 */
export class AdaptiveRateLimiter {
  private readonly store: RateLimitStore;
  private readonly securityStore: RateLimitStore;
  private readonly burstStore: RateLimitStore;
  private readonly ipCheckers: ((ip: string) => Promise<boolean>)[] = [];

  constructor(
    private readonly config: {
      standardLimit: number;
      penaltyLimit: number;
      windowMs: number;
      securityThreshold: number;
      burstThreshold: number;
    },
    store?: RateLimitStore,
    securityStore?: RateLimitStore,
    burstStore?: RateLimitStore,
  ) {
    this.store = store || new MemoryStore(config.windowMs);
    this.securityStore = securityStore || new MemoryStore(config.windowMs);
    this.burstStore = burstStore || new MemoryStore(config.windowMs * 10);
  }

  /**
   * Automates Incident Response by globally "killing" a session or IP.
   * This sets an infinite (effectively 1-year) block on the ID.
   *
   * @param id The client ID to block.
   *
   * @remarks
   * **Persistence warning**: If the underlying store is `MemoryStore` (the default),
   * the block is held in process memory and will be **lost on process restart**.
   * For a persistent kill-switch that survives restarts and works across multiple
   * instances, pass a `RedisStore` as the `store` and `securityStore` arguments
   * to the `AdaptiveRateLimiter` constructor.
   *
   * @see {@link RedisStore} for a production-grade persistent store.
   */
  async triggerGlobalKillSwitch(id: string): Promise<void> {
    getTelemetryProvider().onKillSwitchTriggered?.(id);
    const ONE_YEAR_MS = 365 * 24 * 60 * 60 * 1000;
    await this.securityStore.setTTL(`${id}:killed`, 1, ONE_YEAR_MS);
    await this.securityStore.setTTL(`${id}:score`, 99999, ONE_YEAR_MS);
    await this.store.setTTL(id, 99999, ONE_YEAR_MS);
    // eslint-disable-next-line no-control-regex
    const safeId = id.replaceAll(/[\x00-\x1f\x7f]/g, ' ');
    console.warn(`Mitigator: Global Kill-Switch triggered for actor: ${safeId}`);
  }

  /** Cleans up any internal MemoryStore timers. */
  destroy(): void {
    if (this.store instanceof MemoryStore) this.store.destroy();
    if (this.securityStore instanceof MemoryStore) this.securityStore.destroy();
    if (this.burstStore instanceof MemoryStore) this.burstStore.destroy();
  }

  registerIPChecker(checker: (ip: string) => Promise<boolean>): void {
    this.ipCheckers.push(checker);
  }

  async recordSecurityEvent(id: string, weight: number = 1): Promise<void> {
    getTelemetryProvider().onSecurityEvent?.(id, weight);
    await this.securityStore.increment(`${id}:score`, weight);
  }

  async isLimited(id: string): Promise<boolean> {
    for (const checker of this.ipCheckers) {
      if (await checker(id)) return true;
    }

    if (await this.securityStore.get(`${id}:killed`)) {
      getTelemetryProvider().onRateLimitBlocked?.(id, 'penalty');
      return true;
    }

    const score = (await this.securityStore.get(`${id}:score`)) || 0;
    const bursts = (await this.burstStore.get(`${id}:bursts`)) || 0;

    const isCompromised =
      score >= this.config.securityThreshold || bursts >= this.config.burstThreshold;
    const currentLimit = isCompromised ? this.config.penaltyLimit : this.config.standardLimit;

    const count = await this.store.increment(id);

    if (count > currentLimit) {
      if (count === currentLimit + 1) {
        await this.burstStore.increment(`${id}:bursts`, 1);
      }
      getTelemetryProvider().onRateLimitBlocked?.(id, isCompromised ? 'penalty' : 'standard');
      return true;
    }

    return false;
  }

  async isHighRisk(id: string): Promise<boolean> {
    const score = (await this.securityStore.get(`${id}:score`)) || 0;
    const bursts = (await this.burstStore.get(`${id}:bursts`)) || 0;
    return score >= this.config.securityThreshold || bursts >= this.config.burstThreshold;
  }
}

/**
 * Basic Fixed Window RateLimiter for backward compatibility.
 */
export class RateLimiter {
  private readonly store: RateLimitStore;

  constructor(
    private readonly limit: number,
    private readonly windowMs: number,
    store?: RateLimitStore,
  ) {
    this.store = store || new MemoryStore(windowMs);
  }

  async isLimited(id: string): Promise<boolean> {
    const count = await this.store.increment(id);
    return count > this.limit;
  }

  destroy(): void {
    if (this.store instanceof MemoryStore) this.store.destroy();
  }
}
