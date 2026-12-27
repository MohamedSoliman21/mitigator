/**
 * Standard security header presets (frozen to prevent runtime policy tampering).
 */
export const standardHeaders = Object.freeze({
  'Content-Security-Policy':
    "default-src 'self'; img-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; object-src 'none'",
  'X-Frame-Options': 'DENY',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains; preload',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Embedder-Policy': 'require-corp',
  'Cross-Origin-Resource-Policy': 'same-origin',
});

/**
 * CSP Directive Map type.
 */
export type CSPDirectives = {
  'default-src'?: string[];
  'script-src'?: string[];
  'style-src'?: string[];
  'img-src'?: string[];
  'connect-src'?: string[];
  'font-src'?: string[];
  'object-src'?: string[];
  'media-src'?: string[];
  'frame-src'?: string[];
  sandbox?: string[];
  'report-uri'?: string[];
  'child-src'?: string[];
  'form-action'?: string[];
  'frame-ancestors'?: string[];
  'plugin-types'?: string[];
  'base-uri'?: string[];
  'report-to'?: string[];
  'worker-src'?: string[];
  'manifest-src'?: string[];
  'prefetch-src'?: string[];
  'navigate-to'?: string[];
};

/**
 * Generates a random base64 nonce for CSP headers using Web Crypto (`globalThis.crypto`),
 * compatible with Node.js >=20, browsers, and Edge runtimes.
 */
export const generateNonce = (length: number = 16): string => {
  const bytes = new Uint8Array(length);
  globalThis.crypto.getRandomValues(bytes);
  let binary = '';
  for (const element of bytes) {
    binary += String.fromCodePoint(element);
  }
  return globalThis.btoa(binary);
};

const CSP_NONCE_REGEX = /^[A-Za-z0-9+/=-]+$/;
const CSP_DIRECTIVE_REGEX = /^[a-zA-Z0-9-]+$/;
// eslint-disable-next-line no-control-regex
const UNSAFE_HEADER_CHARS = /[\x00-\x1f\x7f;]/;

const assertValidNonce = (nonce: string): void => {
  if (!nonce || !CSP_NONCE_REGEX.test(nonce)) {
    throw new Error('Security Error: Invalid CSP nonce contains unsafe characters.');
  }
};

/**
 * Builds a CSP string with strict directive, source, and nonce validation
 * to prevent CSP directive injection and HTTP header splitting (CRLF).
 */
export const buildCSP = (directives: CSPDirectives, nonce?: string): string => {
  if (nonce !== undefined) {
    assertValidNonce(nonce);
  }
  return Object.entries(directives)
    .filter((entry): entry is [string, string[]] => {
      const sources = entry[1];
      return Array.isArray(sources) && sources.length > 0;
    })
    .map(([directive, sources]) => {
      if (!CSP_DIRECTIVE_REGEX.test(directive)) {
        throw new Error(`Security Error: Invalid CSP directive name "${directive}".`);
      }
      for (const src of sources) {
        if (UNSAFE_HEADER_CHARS.test(src)) {
          throw new Error('Security Error: CSP source contains unsafe header characters.');
        }
      }
      const updatedSources =
        nonce && (directive === 'script-src' || directive === 'style-src')
          ? [...sources, `'nonce-${nonce}'`]
          : sources;
      return `${directive} ${updatedSources.join(' ')}`;
    })
    .join('; ');
};

/**
 * Builds a 'Strict CSP' using `'strict-dynamic'` and a validated per-request nonce.
 *
 * @param nonce The nonce generated for the current request.
 * @returns {string} The formatted Strict CSP string.
 */
export const buildStrictCSP = (nonce: string): string => {
  assertValidNonce(nonce);
  return buildCSP({
    'object-src': ["'none'"],
    'script-src': ["'strict-dynamic'", `'nonce-${nonce}'`, "'unsafe-inline'", 'http:', 'https:'],
    'base-uri': ["'none'"],
  });
};

/**
 * Parses CSP violation reports in both legacy `application/csp-report` format
 * and Reporting API v1 `application/reports+json` format (`body.blockedURL`).
 */
export const parseCSPReport = (reportBody: unknown) => {
  if (!reportBody || typeof reportBody !== 'object') return null;
  const bodyRecord = reportBody as Record<string, unknown>;
  const firstEntry = Array.isArray(reportBody)
    ? (reportBody[0] as Record<string, unknown> | undefined)
    : bodyRecord;
  const rawReport =
    (bodyRecord['csp-report'] as Record<string, unknown> | undefined) ||
    (firstEntry?.body && typeof firstEntry.body === 'object'
      ? (firstEntry.body as Record<string, unknown>)
      : firstEntry);

  const blockedUri = rawReport?.['blocked-uri'] ?? rawReport?.['blockedURL'];
  if (!blockedUri) return null;
  return {
    documentUri: rawReport?.['document-uri'] ?? rawReport?.['documentURL'],
    referrer: rawReport?.['referrer'],
    blockedUri,
    violatedDirective: rawReport?.['violated-directive'] ?? rawReport?.['effectiveDirective'],
    originalPolicy: rawReport?.['original-policy'] ?? rawReport?.['originalPolicy'],
    disposition: rawReport?.['disposition'],
    statusCode: rawReport?.['status-code'] ?? rawReport?.['statusCode'],
    timestamp: new Date().toISOString(),
  };
};

/**
 * Returns a secure-by-default CSP string.
 */
export const secureCSP = buildCSP({
  'default-src': ["'none'"],
  'script-src': ["'self'"],
  'style-src': ["'self'"],
  'img-src': ["'self'"],
  'connect-src': ["'self'"],
  'font-src': ["'self'"],
  'object-src': ["'none'"],
  'base-uri': ["'none'"],
  'form-action': ["'self'"],
  'frame-ancestors': ["'none'"],
});

/**
 * Cross-Origin Isolation headers (Spectre / SharedArrayBuffer defense).
 * Opt-in preset for applications that can enforce strict cross-origin isolation.
 */
export const crossOriginIsolationHeaders = {
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Embedder-Policy': 'require-corp',
  'Cross-Origin-Resource-Policy': 'same-origin',
} as const;

/**
 * Builds a `Permissions-Policy` header value from a directive map.
 *
 * @example
 * buildPermissionsPolicy({ camera: [], microphone: [], geolocation: ['self'] })
 * // => "camera=(), microphone=(), geolocation=(self)"
 */
export const buildPermissionsPolicy = (directives: Record<string, string[]>): string => {
  return Object.entries(directives)
    .map(([feature, allowlist]) => {
      if (!CSP_DIRECTIVE_REGEX.test(feature)) {
        throw new Error(`Security Error: Invalid Permissions-Policy feature "${feature}".`);
      }
      if (allowlist.length === 1 && allowlist[0] === '*') {
        return `${feature}=*`;
      }
      const formatted = allowlist
        .map((origin) => {
          // eslint-disable-next-line no-control-regex
          if (/[\x00-\x1f\x7f",]/.test(origin)) {
            throw new Error(
              'Security Error: Permissions-Policy origin contains unsafe characters.',
            );
          }
          return origin === 'self' || origin === '*' ? origin : `"${origin}"`;
        })
        .join(' ');
      return `${feature}=(${formatted})`;
    })
    .join(', ');
};

export interface CorsGuardOptions {
  allowedOrigins: string[];
  allowCredentials?: boolean;
  allowedMethods?: string[];
  allowedHeaders?: string[];
  maxAge?: number;
}

/**
 * Creates a strict CORS header generator that only emits CORS headers for
 * explicitly allowlisted origins (never reflects arbitrary `Origin` headers).
 *
 * @throws {Error} If `allowedOrigins` includes `'*'` while `allowCredentials` is `true`.
 */
export const createCorsGuard = (options: CorsGuardOptions) => {
  const {
    allowedOrigins,
    allowCredentials = false,
    allowedMethods = ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders = ['Content-Type', 'Authorization'],
    maxAge = 86400,
  } = options;

  const origins = new Set(allowedOrigins);
  const methods = [...allowedMethods];
  const allowHdrs = [...allowedHeaders];

  if (allowCredentials && origins.has('*')) {
    throw new Error(
      'Security Error: Wildcard "*" origin cannot be combined with allowCredentials: true.',
    );
  }

  return (requestOrigin?: string): Record<string, string> | null => {
    if (!requestOrigin) return null;
    const isWildcard = origins.has('*');
    if (!isWildcard && !origins.has(requestOrigin)) {
      return null;
    }

    const headers: Record<string, string> = {
      'Access-Control-Allow-Origin': isWildcard ? '*' : requestOrigin,
      'Access-Control-Allow-Methods': methods.join(', '),
      'Access-Control-Allow-Headers': allowHdrs.join(', '),
      'Access-Control-Max-Age': String(maxAge),
      Vary: 'Origin',
    };

    if (allowCredentials) {
      headers['Access-Control-Allow-Credentials'] = 'true';
    }

    return headers;
  };
};
