import { createHash, createHmac, randomBytes } from 'node:crypto';
import { SecureError, redact } from './index.js';
import * as headers from '../headers/index.js';
import * as sanitize from '../sanitize/index.js';
import * as safeJson from '../safe-json/index.js';
import * as validate from '../validate/index.js';

import { RateLimiter, MemoryStore, type RateLimitStore } from '../rate-limit/index.js';

export interface ExpressRequestLike {
  ip?: string;
  socket?: { remoteAddress?: string };
  connection?: { remoteAddress?: string };
  body?: unknown;
  mitigator?: {
    sanitize: (html: string) => string;
    safeJson: <T = unknown>(text: string) => T;
  };
}

export interface ExpressResponseLike {
  headersSent?: boolean;
  setHeader(name: string, value: string): void;
  status(code: number): {
    json(body: unknown): void;
  };
}

export type ExpressNextFunction = (err?: unknown) => void;

export interface NextJsResponseLike {
  headers: {
    set(name: string, value: string): void;
  };
}

export interface BaseLoggerLike {
  info: (message: string, ...args: unknown[]) => void;
  error: (message: string, ...args: unknown[]) => void;
  warn: (message: string, ...args: unknown[]) => void;
}

export interface FastifyRequestLike {
  ip?: string;
  body?: unknown;
  mitigator?: {
    sanitize: (html: string) => string;
    safeJson: <T = unknown>(text: string) => T;
  };
}

export interface FastifyReplyLike {
  header(name: string, value: string): FastifyReplyLike;
  code(statusCode: number): {
    send(payload: unknown): FastifyReplyLike;
  };
}

export interface FastifyInstanceLike {
  addHook(
    name: 'onRequest' | 'preHandler',
    hook: (req: FastifyRequestLike, reply: FastifyReplyLike) => Promise<unknown> | void,
  ): void;
}

export interface ServerMiddlewareOptions {
  rateLimit?: boolean;
  rateLimitWindowMs?: number;
  rateLimitMax?: number;
  /** Optional custom `RateLimitStore` (e.g. `RedisStore`) for distributed deployments. */
  store?: RateLimitStore;
  /** Optional header overrides (set a value to `null` to omit a default header such as `COEP`). */
  headers?: Record<string, string | null>;
}

const resolveHeaders = (overrides?: Record<string, string | null>): Record<string, string> => {
  const out: Record<string, string> = { ...headers.standardHeaders };
  if (overrides) {
    for (const [k, v] of Object.entries(overrides)) {
      if (v === null) delete out[k];
      else out[k] = v;
    }
  }
  return out;
};

/**
 * A lightweight Express middleware preset (safe for both Express 4 and Express 5).
 */
export const expressMiddleware = (options: ServerMiddlewareOptions = {}) => {
  const effectiveHeaders = resolveHeaders(options.headers);
  const limiter = options.rateLimit
    ? new RateLimiter(
        options.rateLimitMax || 100,
        options.rateLimitWindowMs || 60000,
        options.store || new MemoryStore(options.rateLimitWindowMs || 60000),
      )
    : null;

  return (req: ExpressRequestLike, res: ExpressResponseLike, next: ExpressNextFunction) => {
    const run = async () => {
      Object.entries(effectiveHeaders).forEach(([key, value]) => {
        res.setHeader(key, value);
      });

      if (limiter) {
        const ip =
          req.ip || req.socket?.remoteAddress || req.connection?.remoteAddress || 'unknown';
        if (await limiter.isLimited(ip)) {
          res.status(429).json({ error: 'Too Many Requests' });
          return;
        }
      }

      try {
        if (req.body && typeof req.body === 'object') {
          if (validate.scanForSecrets(req.body)) {
            next(
              new SecureError(
                'Security Violation: Potential secret leakage detected.',
                'BAD_INPUT',
              ),
            );
            return;
          }
        }
      } catch {
        next(new SecureError('Security Violation: Suspicious input detected.', 'BAD_INPUT'));
        return;
      }
      req.mitigator = {
        sanitize: (html: string) => sanitize.sanitizeHtml(html),
        safeJson: (text: string) => safeJson.parse(text),
      };
      next();
    };
    return run().catch(next);
  };
};

/**
 * Next.js Edge Middleware Preset.
 * Note: Next.js edge runtime doesn't support all Node APIs, so we keep it lightweight.
 */
export const nextJsMiddleware = (_req: unknown, res: NextJsResponseLike) => {
  Object.entries(headers.standardHeaders).forEach(([key, value]) => {
    res.headers.set(key, value);
  });
  return res;
};

const toSecureError = (err: unknown, fallbackCode?: string): SecureError => {
  if (err instanceof SecureError) return err;
  let msg = 'Error';
  if (err instanceof Error) msg = err.message;
  else if (typeof err === 'string' || typeof err === 'number' || typeof err === 'boolean')
    msg = String(err);
  return new SecureError(msg, fallbackCode);
};

/**
 * Global response error handler for Express.
 */
export const expressErrorHandler = (
  err: unknown,
  _req: ExpressRequestLike,
  res: ExpressResponseLike,
  next: ExpressNextFunction,
) => {
  if (res.headersSent) {
    return next(err);
  }
  const secureErr = toSecureError(err);
  res.status(secureErr.code === 'BAD_INPUT' ? 400 : 500).json(secureErr.toJSON());
};

const sanitizeLogMessage = (msg: string): string => {
  // Strip CR, LF, and ASCII control characters to prevent log injection (CWE-117)
  // eslint-disable-next-line no-control-regex
  return msg.replaceAll(/[\x00-\x1f\x7f]/g, ' ');
};

/**
 * Secure Logger with Cryptographic Hash-Chain (Tamper-Evident Logs).
 * Every entry is linked to the previous one via SHA-256 (or keyed HMAC-SHA-256 when
 * `secret` is provided) computed over the *redacted* canonical payload so external
 * verifiers can independently validate log integrity.
 */
export class SecureLoggerChain {
  private readonly genesisHash: string;
  private lastHash: string;
  private readonly secret?: string | Buffer;

  constructor(
    private readonly baseLogger: BaseLoggerLike,
    options: { secret?: string | Buffer } = {},
  ) {
    this.secret = options.secret;
    this.genesisHash = createHash('sha256').update(randomBytes(32)).digest('hex');
    this.lastHash = this.genesisHash;
  }

  getGenesisHash(): string {
    return this.genesisHash;
  }

  getLastHash(): string {
    return this.lastHash;
  }

  private chain(msg: string, redactedData: unknown): string {
    const payload = JSON.stringify({ msg, data: redactedData, prev: this.lastHash });
    this.lastHash = this.secret
      ? createHmac('sha256', this.secret).update(payload).digest('hex')
      : createHash('sha256').update(payload).digest('hex');
    return this.lastHash;
  }

  info(msg: string, data?: unknown) {
    const cleanMsg = sanitizeLogMessage(msg);
    const safeData = redact(data);
    const hash = this.chain(cleanMsg, safeData);
    this.baseLogger.info(`[CHAIN:${hash}] ${cleanMsg}`, safeData);
  }

  warn(msg: string, data?: unknown) {
    if (validate.scanForSecrets(data)) {
      this.baseLogger.warn('CRITICAL: Secret leakage blocked!');
      return;
    }
    const cleanMsg = sanitizeLogMessage(msg);
    const safeData = redact(data);
    const hash = this.chain(cleanMsg, safeData);
    this.baseLogger.warn(`[CHAIN:${hash}] ${cleanMsg}`, safeData);
  }

  error(msg: string, err?: unknown) {
    const cleanMsg = sanitizeLogMessage(msg);
    const secureErr = toSecureError(err);
    const safeData = redact(secureErr.toJSON());
    const hash = this.chain(cleanMsg, safeData);
    this.baseLogger.error(`[CHAIN:${hash}] ${cleanMsg}`, safeData);
  }
}

/**
 * Convenience logger creator.
 */
export const createSecureLogger = (baseLogger: BaseLoggerLike) => new SecureLoggerChain(baseLogger);

/**
 * Fastify Plugin Preset.
 * Fastify hooks to inject secure headers, rate limiter, and scan inputs.
 */
export const fastifyPlugin = (
  options: { rateLimit?: boolean; rateLimitWindowMs?: number; rateLimitMax?: number } = {},
) => {
  const limiter = options.rateLimit
    ? new RateLimiter(
        options.rateLimitMax || 100,
        options.rateLimitWindowMs || 60000,
        new MemoryStore(options.rateLimitWindowMs || 60000),
      )
    : null;

  const plugin = (fastify: FastifyInstanceLike): Promise<void> => {
    fastify.addHook('onRequest', async (req: FastifyRequestLike, reply: FastifyReplyLike) => {
      Object.entries(headers.standardHeaders).forEach(([key, value]) => {
        reply.header(key, value);
      });

      if (limiter) {
        const ip = req.ip || 'unknown';
        if (await limiter.isLimited(ip)) {
          reply.code(429).send({ error: 'Too Many Requests' });
          return reply;
        }
      }
    });

    fastify.addHook('preHandler', (req: FastifyRequestLike, reply: FastifyReplyLike) => {
      try {
        if (req.body && typeof req.body === 'object') {
          if (validate.scanForSecrets(req.body)) {
            throw new SecureError(
              'Security Violation: Potential secret leakage detected.',
              'BAD_INPUT',
            );
          }
        }
      } catch (err: unknown) {
        const secureErr = toSecureError(err, 'BAD_INPUT');
        reply.code(400).send(secureErr.toJSON());
        return Promise.resolve(reply);
      }

      req.mitigator = {
        sanitize: (html: string) => sanitize.sanitizeHtml(html),
        safeJson: (text: string) => safeJson.parse(text),
      };
      return Promise.resolve();
    });

    return Promise.resolve();
  };

  // Standard fastify-plugin protocol: break Fastify encapsulation so hooks apply to parent routes
  Object.defineProperty(plugin, Symbol.for('skip-override'), { value: true });
  return plugin;
};

/**
 * DI-friendly NestJS Middleware factory (preferred over static `NestJsMitigatorMiddleware.configure`).
 */
export const createMitigatorMiddleware = (options: ServerMiddlewareOptions = {}) => {
  const effectiveHeaders = resolveHeaders(options.headers);
  const limiter = options.rateLimit
    ? new RateLimiter(
        options.rateLimitMax || 100,
        options.rateLimitWindowMs || 60000,
        options.store || new MemoryStore(options.rateLimitWindowMs || 60000),
      )
    : null;

  return class ConfiguredMitigatorMiddleware {
    async use(req: ExpressRequestLike, res: ExpressResponseLike, next: () => void) {
      Object.entries(effectiveHeaders).forEach(([key, value]) => {
        res.setHeader(key, value);
      });

      if (limiter) {
        const ip =
          req.ip || req.socket?.remoteAddress || req.connection?.remoteAddress || 'unknown';
        if (await limiter.isLimited(ip)) {
          res.status(429).json({ error: 'Too Many Requests' });
          return;
        }
      }

      try {
        if (req.body && typeof req.body === 'object') {
          if (validate.scanForSecrets(req.body)) {
            throw new SecureError(
              'Security Violation: Potential secret leakage detected.',
              'BAD_INPUT',
            );
          }
        }
      } catch (err: unknown) {
        const secureErr = toSecureError(err, 'BAD_INPUT');
        res.status(400).json(secureErr.toJSON());
        return;
      }

      req.mitigator = {
        sanitize: (html: string) => sanitize.sanitizeHtml(html),
        safeJson: (text: string) => safeJson.parse(text),
      };
      next();
    }
  };
};

/**
 * NestJS Guard / Middleware class creator.
 * @deprecated Static `configure()` is scheduled for removal in v3.0.0; prefer {@link createMitigatorMiddleware}.
 */
export class NestJsMitigatorMiddleware {
  private static limiter: RateLimiter | null = null;

  static configure(
    options: { rateLimit?: boolean; rateLimitWindowMs?: number; rateLimitMax?: number } = {},
  ) {
    if (options.rateLimit) {
      this.limiter = new RateLimiter(
        options.rateLimitMax || 100,
        options.rateLimitWindowMs || 60000,
        new MemoryStore(options.rateLimitWindowMs || 60000),
      );
    } else {
      this.limiter = null;
    }
  }

  async use(req: ExpressRequestLike, res: ExpressResponseLike, next: () => void) {
    Object.entries(headers.standardHeaders).forEach(([key, value]) => {
      res.setHeader(key, value);
    });

    if (NestJsMitigatorMiddleware.limiter) {
      const ip = req.ip || req.connection?.remoteAddress || 'unknown';
      if (await NestJsMitigatorMiddleware.limiter.isLimited(ip)) {
        res.status(429).json({ error: 'Too Many Requests' });
        return;
      }
    }

    try {
      if (req.body && typeof req.body === 'object') {
        if (validate.scanForSecrets(req.body)) {
          throw new SecureError(
            'Security Violation: Potential secret leakage detected.',
            'BAD_INPUT',
          );
        }
      }
    } catch (err: unknown) {
      const secureErr = toSecureError(err, 'BAD_INPUT');
      res.status(400).json(secureErr.toJSON());
      return;
    }

    req.mitigator = {
      sanitize: (html: string) => sanitize.sanitizeHtml(html),
      safeJson: (text: string) => safeJson.parse(text),
    };
    next();
  }
}

export interface FetchMiddlewareOptions {
  rateLimit?: boolean;
  rateLimitWindowMs?: number;
  rateLimitMax?: number;
  /**
   * Custom client IP resolver (recommended in production).
   * Overrides `trustedProxyHops` and header-based extraction.
   */
  getClientIp?: (request: Request) => string;
  /**
   * Number of trusted reverse proxies in front of the application.
   * When set (e.g. `1`), extracts the IP from the right-hand side of `X-Forwarded-For`
   * so client-spoofed leftmost entries cannot bypass rate limiting.
   */
  trustedProxyHops?: number;
}

const resolveFetchClientIp = (request: Request, options: FetchMiddlewareOptions): string => {
  if (options.getClientIp) {
    return options.getClientIp(request) || 'unknown';
  }
  const hops = options.trustedProxyHops ?? 0;
  // Fail-closed: do NOT trust client-spoofable proxy headers unless trustedProxyHops > 0
  if (hops <= 0) {
    return 'unknown';
  }
  const xff = request.headers.get('x-forwarded-for');
  if (xff) {
    const parts = xff
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (parts.length > 0) {
      const idx = Math.max(0, parts.length - hops);
      return parts[idx];
    }
  }
  return (
    request.headers.get('cf-connecting-ip')?.trim() ||
    request.headers.get('x-real-ip')?.trim() ||
    'unknown'
  );
};

/**
 * Universal Fetch-standard security middleware for Hono, Bun, Deno, Cloudflare Workers,
 * and Next.js App Router. Returns a `429` Response if rate-limited, or `null` if allowed,
 * along with the security `headers` to apply to the outgoing Response.
 */
export const fetchMiddleware = async (
  request: Request,
  options: FetchMiddlewareOptions = {},
  limiter?: RateLimiter,
): Promise<{ blocked: Response | null; headers: Record<string, string> }> => {
  const securityHeaders = { ...headers.standardHeaders };
  if (options.rateLimit && limiter) {
    const ip = resolveFetchClientIp(request, options);
    if (await limiter.isLimited(ip)) {
      return {
        blocked: new Response(JSON.stringify({ error: 'Too Many Requests' }), {
          status: 429,
          headers: { 'Content-Type': 'application/json', ...securityHeaders },
        }),
        headers: securityHeaders,
      };
    }
  }
  return { blocked: null, headers: securityHeaders };
};
