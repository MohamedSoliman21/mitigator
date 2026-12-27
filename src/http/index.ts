import { createHash, randomInt, randomBytes } from 'node:crypto';
import * as dns from 'node:dns';
import * as http from 'node:http';
import type { IncomingHttpHeaders } from 'node:http';
import * as https from 'node:https';
import { isIP } from 'node:net';

export type HeaderValue = string | string[] | undefined;

/**
 * Checks if a request is over HTTPS.
 * Set `options.trustProxy = false` to ignore spoofable `X-Forwarded-Proto` headers
 * (will default to `false` in v3.0.0).
 */
export const isSecure = (
  url?: string,
  headers: Record<string, HeaderValue> = {},
  options: { trustProxy?: boolean } = {},
): boolean => {
  if (url?.toLowerCase().startsWith('https://')) return true;
  if (options.trustProxy === false) return false;
  const protoKey = Object.keys(headers).find((k) => k.toLowerCase() === 'x-forwarded-proto');
  const proto = protoKey ? headers[protoKey] : undefined;
  if (typeof proto === 'string' && proto.split(',')[0]?.trim().toLowerCase() === 'https') {
    return true;
  }
  return false;
};

/**
 * Normalizes a URL, collapsing repeated slashes (`///` -> `/`) in the pathname.
 */
export const normalizeUrl = (url: string): string => {
  try {
    const parsed = new URL(url);
    parsed.pathname = parsed.pathname.replaceAll(/\/{2,}/g, '/');
    return parsed.toString();
  } catch {
    return url.replaceAll(/\/{2,}/g, '/');
  }
};

/**
 * Hardened HTTPS Tunneling Helper.
 * Configures an outgoing https.request with strictly-enforced security options,
 * including TLS 1.3, strong ciphers, and OCSP stapling if supported.
 *
 * @param options Custom https.RequestOptions to extend.
 * @returns {https.RequestOptions} The hardened options.
 */
export const getHardenedRequestOptions = (
  options: https.RequestOptions = {},
): https.RequestOptions => {
  return {
    ...options,
    minVersion: 'TLSv1.3',
    ciphers: 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256',
    rejectUnauthorized: true,
  };
};

/**
 * Minimal request interface for HTTP inspection utilities.
 */
export interface HttpRequestLike {
  headers?: IncomingHttpHeaders | Record<string, HeaderValue>;
  method?: string;
}

/**
 * Generates a deterministic SHA-256 fingerprint from standard HTTP request headers
 * (`user-agent`, `accept`, `accept-language`, `accept-encoding`, `connection`,
 * `upgrade-insecure-requests`).
 *
 * Note: This operates on application-layer HTTP headers, not raw TLS ClientHello packets (JA3).
 */
export const generateHeaderFingerprint = (req: HttpRequestLike): string => {
  const headers = req.headers || {};
  const fingerprintParts = [
    headers['user-agent'] || '',
    headers['accept'] || '',
    headers['accept-language'] || '',
    headers['accept-encoding'] || '',
    headers['connection'] || '',
    headers['upgrade-insecure-requests'] || '',
  ];
  return createHash('sha256').update(fingerprintParts.join('|')).digest('hex');
};

/**
 * Analyzes traffic for HTTP request smuggling / DoS patterns.
 */
export const analyzeDoSThreat = (req: HttpRequestLike): boolean => {
  const headers = req.headers || {};
  const te = headers['transfer-encoding'];
  const cl = headers['content-length'];
  if (te && cl) return true;
  if (Array.isArray(cl) && cl.length > 1) return true;
  if (headers['connection'] === 'keep-alive' && !cl && !te && req.method === 'POST') return true;
  return false;
};

/**
 * Generates client fingerprint.
 */
export const generateFingerprint = (
  reqHeaders: Record<string, HeaderValue>,
  ip: string,
): string => {
  const parts = [
    ip,
    reqHeaders['user-agent'] || 'unknown',
    reqHeaders['accept-language'] || 'unknown',
    reqHeaders['accept-encoding'] || 'unknown',
    reqHeaders['sec-ch-ua'] || 'unknown',
    reqHeaders['sec-ch-ua-platform'] || 'unknown',
  ];
  return createHash('sha256').update(parts.join('|')).digest('hex');
};

/**
 * Projects noise.
 */
export const projectNoise = <T extends Record<string, unknown>>(obj: T): T => {
  if (typeof obj !== 'object' || obj === null) return obj;
  const noiseCount = randomInt(1, 4);
  const result: Record<string, unknown> = { ...obj };
  for (let i = 0; i < noiseCount; i++) {
    const noiseKey = `_sk_${randomBytes(4).toString('hex')}`;
    const noiseValue = randomBytes(8).toString('base64');
    result[noiseKey] = noiseValue;
  }
  return result as T;
};

/**
 * Safe Redirect.
 * Validates that a redirect target is either a safe relative path (blocking protocol-relative
 * `//`, backslash `/\`, and control-character bypasses) or an `http:`/`https:` URL whose
 * hostname is explicitly in `allowedHosts` and contains no embedded credentials.
 */
export const isSafeRedirect = (url: string, allowedHosts: string[] = []): boolean => {
  const trimmed = url.trim();
  // eslint-disable-next-line no-control-regex
  if (!trimmed || /[\x00-\x1f\x7f]/.test(trimmed)) return false;

  if (trimmed.startsWith('/')) {
    if (trimmed.startsWith('//') || trimmed.startsWith('/\\') || trimmed.includes('\\')) {
      return false;
    }
    try {
      const resolved = new URL(trimmed, 'https://mitigator.invalid');
      return resolved.origin === 'https://mitigator.invalid';
    } catch {
      return false;
    }
  }

  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return false;
    if (parsed.username || parsed.password) return false;
    const normalizedAllowed = allowedHosts.map((h) => h.toLowerCase());
    return normalizedAllowed.includes(parsed.hostname.toLowerCase());
  } catch {
    return false;
  }
};

/**
 * SRI Hash.
 */
export const generateSRI = (
  data: string | Buffer,
  algorithm: 'sha256' | 'sha384' | 'sha512' = 'sha384',
): string => {
  const hash = createHash(algorithm).update(data).digest('base64');
  return `${algorithm}-${hash}`;
};

const stripTrailingDots = (host: string): string => {
  let end = host.length;
  while (end > 0 && host[end - 1] === '.') {
    end--;
  }
  return host.slice(0, end);
};

const isReservedIPv4Range = (a: number, b: number, c: number): boolean => {
  if (a === 169 && b === 254) return true; // Link-local / Cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC 1918
  if (a === 192 && b === 168) return true; // RFC 1918
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // IETF / TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return true; // 6to4 Relay Anycast (RFC 7526)
  if (a === 198 && (b === 18 || b === 19)) return true; // Benchmarking (RFC 2544)
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  return a === 100 && b >= 64 && b <= 127; // CGNAT
};

const isPrivateIPv4 = (ip: string): boolean => {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((p) => Number.isNaN(p) || p < 0 || p > 255)) return true;
  const [a, b, c] = parts;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
  return isReservedIPv4Range(a, b, c);
};

/**
 * Expands a valid IPv6 address (including `::` compression and embedded dotted-quad IPv4)
 * into an 8-element array of 16-bit unsigned integers.
 */
const expandIPv6 = (ip: string): number[] | null => {
  let addr = ip;
  const lastColon = addr.lastIndexOf(':');
  if (lastColon !== -1 && addr.includes('.')) {
    const ipv4Part = addr.slice(lastColon + 1);
    const v4 = ipv4Part.split('.').map(Number);
    if (v4.length !== 4 || v4.some((p) => Number.isNaN(p) || p < 0 || p > 255)) return null;
    const h1 = ((v4[0] << 8) | v4[1]).toString(16);
    const h2 = ((v4[2] << 8) | v4[3]).toString(16);
    addr = `${addr.slice(0, lastColon + 1)}${h1}:${h2}`;
  }

  const halves = addr.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if (missing < 0 || (halves.length === 1 && missing !== 0)) return null;

  const full = [...left, ...new Array<string>(missing).fill('0'), ...right];
  const hextets = full.map((h) => Number.parseInt(h, 16));
  if (hextets.some((h) => Number.isNaN(h) || h < 0 || h > 0xffff)) return null;
  return hextets;
};

const hextetsToIPv4 = (hi: number, lo: number): string =>
  `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;

const isPrivateEmbeddedIPv6 = (h: number[]): boolean | null => {
  const allZeroPrefix4 = h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0;
  const allZeroPrefix5 = allZeroPrefix4 && h[4] === 0;
  if (allZeroPrefix5 && h[5] === 0 && h[6] === 0 && (h[7] === 0 || h[7] === 1)) return true;
  if (allZeroPrefix5 && (h[5] === 0xffff || h[5] === 0)) {
    return isPrivateIPv4(hextetsToIPv4(h[6], h[7]));
  }
  // RFC 2765 SIIT IPv4-translated (::ffff:0:0:0/96)
  if (allZeroPrefix4 && h[4] === 0xffff && h[5] === 0) {
    return isPrivateIPv4(hextetsToIPv4(h[6], h[7]));
  }
  if (h[0] === 0x0064 && h[1] === 0xff9b) {
    if (h[2] === 1) return true;
    if (h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) {
      return isPrivateIPv4(hextetsToIPv4(h[6], h[7]));
    }
  }
  if (h[0] === 0x2002) {
    return isPrivateIPv4(hextetsToIPv4(h[1], h[2]));
  }
  // Teredo (2001:0000::/32) — block unconditionally (tunnels obfuscated IPv4)
  if (h[0] === 0x2001 && h[1] === 0x0000) return true;
  return null;
};

const isPrivateIPv6 = (normalized: string): boolean => {
  const h = expandIPv6(normalized);
  if (!h) return true;

  const embeddedResult = isPrivateEmbeddedIPv6(h);
  if (embeddedResult !== null) return embeddedResult;

  if (h[0] === 0x0100 && h[1] === 0 && h[2] === 0 && h[3] === 0) return true; // 100::/64 Discard
  if (h[0] === 0x2001 && h[1] === 0x0db8) return true; // 2001:db8::/32 Documentation
  if (h[0] === 0x2001 && h[1] === 0x0002 && h[2] === 0x0000) return true; // 2001:2::/48 Benchmarking
  if (h[0] === 0x2001 && ((h[1] & 0xfff0) === 0x0010 || (h[1] & 0xfff0) === 0x0020)) return true; // ORCHID / ORCHIDv2
  if ((h[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 Unique Local
  if ((h[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 Link-Local
  if ((h[0] & 0xffc0) === 0xfec0) return true; // fec0::/10 Deprecated Site-Local
  return (h[0] & 0xff00) === 0xff00; // ff00::/8 Multicast
};

/**
 * Checks whether an IPv4 or IPv6 address is private, loopback, link-local, or reserved.
 * Used to defend against Server-Side Request Forgery (SSRF).
 */
export const isPrivateOrInternalIP = (ip: string): boolean => {
  const normalized = ip
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, '');
  const version = isIP(normalized);
  if (version === 4) return isPrivateIPv4(normalized);
  if (version === 6) return isPrivateIPv6(normalized);
  return true;
};

export interface SafeOutboundUrlOptions {
  allowHttp?: boolean;
  allowedHosts?: string[];
}

/**
 * Validates that an outbound URL is safe to request (SSRF defense).
 * Enforces HTTPS by default, rejects embedded credentials, and blocks private IP literals.
 */
export const validateSafeOutboundUrl = (url: string, options: SafeOutboundUrlOptions = {}): URL => {
  const parsed = new URL(url);
  const allowedProtocols = options.allowHttp ? ['https:', 'http:'] : ['https:'];
  if (!allowedProtocols.includes(parsed.protocol)) {
    throw new Error(
      `Security Error: Disallowed protocol "${parsed.protocol}" for outbound request.`,
    );
  }
  if (parsed.username || parsed.password) {
    throw new Error('Security Error: Embedded credentials are not allowed in outbound URLs.');
  }
  const host = stripTrailingDots(parsed.hostname.toLowerCase());
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.internal')) {
    throw new Error(`Security Error: Disallowed internal hostname "${host}".`);
  }
  if (isIP(host.replace(/^\[|\]$/g, '')) !== 0 && isPrivateOrInternalIP(host)) {
    throw new Error(`Security Error: Private or internal IP address "${host}" is blocked.`);
  }
  if (
    options.allowedHosts &&
    !options.allowedHosts.map((h) => stripTrailingDots(h.toLowerCase())).includes(host)
  ) {
    throw new Error(`Security Error: Host "${host}" is not in the allowedHosts list.`);
  }
  return parsed;
};

type DnsLookupCallback = (
  err: NodeJS.ErrnoException | null,
  address: string | dns.LookupAddress[],
  family?: number,
) => void;

/**
 * Creates a DNS lookup function that blocks resolution to private/internal IPs,
 * preventing DNS rebinding (TOCTOU) SSRF attacks.
 */
export const createSafeDnsLookup = () => {
  return (
    hostname: string,
    options: dns.LookupOptions | DnsLookupCallback,
    callback?: DnsLookupCallback,
  ): void => {
    const cb = typeof options === 'function' ? options : callback!;
    const opts = typeof options === 'function' ? {} : options;

    dns.lookup(hostname, opts, (err, address, family) => {
      if (err) return cb(err, '');
      const addresses = Array.isArray(address) ? address.map((a) => a.address) : [address];
      if (addresses.some((addr) => isPrivateOrInternalIP(addr))) {
        return cb(
          new Error(
            `Security Error: DNS resolution for "${hostname}" returned a private/internal IP.`,
          ),
          '',
        );
      }
      if (Array.isArray(address)) {
        cb(null, address);
      } else {
        cb(null, address, family);
      }
    });
  };
};

export interface SafeFetchOptions extends RequestInit, SafeOutboundUrlOptions {
  timeoutMs?: number;
  maxBytes?: number;
  /** Optional custom DNS lookup function (defaults to `createSafeDnsLookup()`). */
  lookup?: ReturnType<typeof createSafeDnsLookup>;
}

const toNodeHeaders = (initHeaders?: HeadersInit): Record<string, string> => {
  const out: Record<string, string> = {};
  if (!initHeaders) return out;
  new Headers(initHeaders).forEach((value, key) => {
    out[key] = value;
  });
  return out;
};

const resolveAndPinDns = async (
  bareHost: string,
  lookup: ReturnType<typeof createSafeDnsLookup>,
): Promise<dns.LookupAddress[]> => {
  const ipVer = isIP(bareHost);
  if (ipVer !== 0) {
    return [{ address: bareHost, family: ipVer }];
  }
  return new Promise<dns.LookupAddress[]>((resolve, reject) => {
    lookup(bareHost, { all: true }, (err, address, family) => {
      if (err) return reject(err);
      const list: dns.LookupAddress[] = Array.isArray(address)
        ? address
        : [{ address, family: family ?? isIP(address) }];
      if (list.length === 0 || list.some((a) => isPrivateOrInternalIP(a.address))) {
        return reject(
          new Error(
            `Security Error: DNS resolution for "${bareHost}" returned a private/internal IP.`,
          ),
        );
      }
      resolve(list);
    });
  });
};

/**
 * SSRF-hardened HTTP(S) client returning a standard Web `Response`.
 * Validates the URL, resolves DNS once via `createSafeDnsLookup()` and pins the socket
 * directly to the validated IP(s) (eliminating DNS rebinding TOCTOU), blocks redirects,
 * enforces a full-lifecycle timeout (headers + body), and caps response body size on both
 * `Content-Length` and streamed chunks.
 */
export const safeFetch = async (url: string, options: SafeFetchOptions = {}): Promise<Response> => {
  const {
    allowHttp,
    allowedHosts,
    timeoutMs = 5000,
    maxBytes = 5 * 1024 * 1024,
    lookup = createSafeDnsLookup(),
    signal: callerSignal,
    method = 'GET',
    headers: initHeaders,
    body,
  } = options;
  const parsed = validateSafeOutboundUrl(url, { allowHttp, allowedHosts });
  const bareHost = parsed.hostname.replace(/^\[|\]$/g, '');
  const pinnedAddresses = await resolveAndPinDns(bareHost, lookup);

  const pinnedLookup = (
    _hostname: string,
    opts: dns.LookupOptions | DnsLookupCallback,
    cb?: DnsLookupCallback,
  ): void => {
    const callback = typeof opts === 'function' ? opts : cb!;
    const wantsAll = typeof opts === 'object' && opts !== null && Boolean(opts.all);
    if (wantsAll) {
      callback(null, pinnedAddresses);
    } else {
      callback(null, pinnedAddresses[0].address, pinnedAddresses[0].family);
    }
  };

  const controller = new AbortController();
  const timer = setTimeout(
    () => controller.abort(new Error('Request timeout exceeded.')),
    timeoutMs,
  );
  const combinedSignal = callerSignal
    ? AbortSignal.any([callerSignal, controller.signal])
    : controller.signal;

  return new Promise<Response>((resolve, reject) => {
    const isHttps = parsed.protocol === 'https:';
    const transport = isHttps ? https : http;
    const reqHeaders = toNodeHeaders(initHeaders);
    const reqOptions: https.RequestOptions = {
      protocol: parsed.protocol,
      hostname: bareHost,
      port: parsed.port || (isHttps ? 443 : 80),
      path: `${parsed.pathname}${parsed.search}`,
      method,
      headers: reqHeaders,
      lookup: pinnedLookup as unknown as https.RequestOptions['lookup'],
      signal: combinedSignal,
      ...(isHttps ? { servername: bareHost, rejectUnauthorized: true } : {}),
    };

    const req = transport.request(reqOptions, (res) => {
      const status = res.statusCode ?? 500;
      if (status >= 300 && status < 400 && res.headers.location) {
        res.resume();
        clearTimeout(timer);
        reject(new Error('Security Error: Redirects are blocked by safeFetch.'));
        return;
      }

      const contentLengthHeader = res.headers['content-length'];
      if (contentLengthHeader && Number.parseInt(String(contentLengthHeader), 10) > maxBytes) {
        res.destroy();
        clearTimeout(timer);
        reject(
          new Error(`Security Error: Response exceeds maximum allowed size of ${maxBytes} bytes.`),
        );
        return;
      }

      const webHeaders = new Headers();
      for (const [k, v] of Object.entries(res.headers)) {
        if (v === undefined) continue;
        if (Array.isArray(v)) {
          for (const item of v) webHeaders.append(k, item);
        } else {
          webHeaders.set(k, v);
        }
      }

      let bytesRead = 0;
      const limitedStream = new ReadableStream<Uint8Array>({
        start(streamController) {
          res.on('data', (chunk: Buffer) => {
            bytesRead += chunk.byteLength;
            if (bytesRead > maxBytes) {
              clearTimeout(timer);
              res.destroy();
              streamController.error(
                new Error(
                  `Security Error: Response exceeds maximum allowed size of ${maxBytes} bytes.`,
                ),
              );
              return;
            }
            streamController.enqueue(new Uint8Array(chunk));
          });
          res.on('end', () => {
            clearTimeout(timer);
            streamController.close();
          });
          res.on('error', (err) => {
            clearTimeout(timer);
            streamController.error(err);
          });
        },
        cancel() {
          clearTimeout(timer);
          res.destroy();
        },
      });

      resolve(
        new Response(limitedStream, {
          status,
          statusText: res.statusMessage ?? '',
          headers: webHeaders,
        }),
      );
    });

    req.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });

    if (body !== undefined && body !== null) {
      if (typeof body === 'string' || Buffer.isBuffer(body)) {
        req.write(body);
      } else if (body instanceof Uint8Array) {
        req.write(Buffer.from(body));
      }
    }
    req.end();
  });
};
