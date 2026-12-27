/**
 * Zero-Node-builtin Edge Runtime entrypoint (`mitigator/edge`).
 *
 * Safe to import in Next.js Edge Middleware, Cloudflare Workers, Deno, Bun,
 * and browser environments without `nodejs_compat` polyfills.
 */
import * as headers from '../headers/index.js';

export { headers };

export interface EdgeResponseLike {
  headers: {
    set(name: string, value: string): void;
  };
}

export interface EdgeMiddlewareOptions {
  /** Optional custom headers to merge over `headers.standardHeaders` (set value to `null` to omit). */
  headers?: Record<string, string | null>;
}

const buildEffectiveHeaders = (
  overrides?: Record<string, string | null>,
): Record<string, string> => {
  const result: Record<string, string> = { ...headers.standardHeaders };
  if (overrides) {
    for (const [k, v] of Object.entries(overrides)) {
      if (v === null) {
        delete result[k];
      } else {
        result[k] = v;
      }
    }
  }
  return result;
};

/**
 * Next.js Edge Middleware Preset (zero Node.js builtins).
 */
export const nextJsMiddleware = (
  _req: unknown,
  res: EdgeResponseLike,
  options: EdgeMiddlewareOptions = {},
) => {
  const effective = buildEffectiveHeaders(options.headers);
  for (const [key, value] of Object.entries(effective)) {
    res.headers.set(key, value);
  }
  return res;
};

export interface EdgeRateLimiterLike {
  isLimited(id: string): Promise<boolean>;
}

export interface EdgeFetchMiddlewareOptions extends EdgeMiddlewareOptions {
  rateLimit?: boolean;
  getClientIp?: (request: Request) => string;
  trustedProxyHops?: number;
}

const resolveEdgeClientIp = (request: Request, options: EdgeFetchMiddlewareOptions): string => {
  if (options.getClientIp) {
    return options.getClientIp(request) || 'unknown';
  }
  const hops = options.trustedProxyHops ?? 0;
  if (hops <= 0) return 'unknown';
  const xff = request.headers.get('x-forwarded-for');
  if (xff) {
    const parts = xff
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (parts.length > 0) {
      return parts[Math.max(0, parts.length - hops)];
    }
  }
  return (
    request.headers.get('cf-connecting-ip')?.trim() ||
    request.headers.get('x-real-ip')?.trim() ||
    'unknown'
  );
};

/**
 * Universal Edge-safe Fetch-standard security middleware for Hono, Bun, Deno,
 * Cloudflare Workers, and Next.js App Router.
 */
export const fetchMiddleware = async (
  request: Request,
  options: EdgeFetchMiddlewareOptions = {},
  limiter?: EdgeRateLimiterLike,
): Promise<{ blocked: Response | null; headers: Record<string, string> }> => {
  const securityHeaders = buildEffectiveHeaders(options.headers);
  if (options.rateLimit && limiter) {
    const ip = resolveEdgeClientIp(request, options);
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

export * as safeJson from '../safe-json/index.js';
export * as safeMerge from '../safe-merge/index.js';
