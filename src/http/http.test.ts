import { describe, it, expect, vi } from 'vitest';
import {
  isSecure,
  normalizeUrl,
  getHardenedRequestOptions,
  generateFingerprint,
  isSafeRedirect,
  generateSRI,
  projectNoise,
  generateHeaderFingerprint,
  analyzeDoSThreat,
  isPrivateOrInternalIP,
  validateSafeOutboundUrl,
  createSafeDnsLookup,
  safeFetch,
} from './index.js';

describe('HTTP Module', () => {
  describe('isSecure', () => {
    it('should return true for https:// URLs', () => {
      expect(isSecure('https://example.com')).toBe(true);
    });

    it('should detect x-forwarded-proto header', () => {
      expect(isSecure('http://example.com', { 'x-forwarded-proto': 'https' })).toBe(true);
    });

    it('should return false for http:// URLs without headers', () => {
      expect(isSecure('http://example.com')).toBe(false);
    });
  });

  describe('normalizeUrl', () => {
    it('should remove duplicate slashes in path', () => {
      expect(normalizeUrl('https://example.com//path//to//res')).toBe(
        'https://example.com/path/to/res',
      );
    });

    it('should handle relative paths too', () => {
      expect(normalizeUrl('/foo//bar')).toBe('/foo/bar');
    });
  });

  describe('getHardenedRequestOptions', () => {
    it('should set TLS 1.3 and strong ciphers', () => {
      const options = getHardenedRequestOptions();
      expect(options.minVersion).toBe('TLSv1.3');
      expect(options.ciphers).toContain('TLS_AES_256_GCM_SHA384');
      expect(options.rejectUnauthorized).toBe(true);
    });
  });

  describe('generateFingerprint', () => {
    it('should return same fingerprint for same client environment', () => {
      const headers = { 'user-agent': 'agent1', 'accept-language': 'en' };
      const ip = '127.0.0.1';
      const fp1 = generateFingerprint(headers, ip);
      const fp2 = generateFingerprint(headers, ip);
      expect(fp1).toBe(fp2);
    });

    it('should handle empty headers gracefully', () => {
      const fp = generateFingerprint({}, '127.0.0.1');
      expect(fp).toBeDefined();
    });

    it('should return different fingerprints for different clients', () => {
      const headers1 = { 'user-agent': 'agent1' };
      const headers2 = { 'user-agent': 'agent2' };
      expect(generateFingerprint(headers1, '1.1.1.1')).not.toBe(
        generateFingerprint(headers2, '1.1.1.1'),
      );
    });
  });

  describe('isSafeRedirect', () => {
    it('should allow relative redirects starting with /', () => {
      expect(isSafeRedirect('/dashboard')).toBe(true);
    });

    it('should block protocol-relative redirects (//)', () => {
      expect(isSafeRedirect('//evil.com')).toBe(false);
    });

    it('should allow absolute redirects if host is whitelisted', () => {
      expect(isSafeRedirect('https://auth.mycompany.com/login', ['auth.mycompany.com'])).toBe(true);
    });

    it('should block absolute redirects if host is NOT whitelisted', () => {
      expect(isSafeRedirect('https://evil.com/login', ['auth.mycompany.com'])).toBe(false);
    });

    it('should return false if URL parsing throws an error', () => {
      expect(isSafeRedirect('not-a-valid-url-at-all', ['auth.mycompany.com'])).toBe(false);
    });
  });

  describe('generateSRI', () => {
    it('should generate correctly formatted SRI string', () => {
      const data = 'alert(1)';
      const sri = generateSRI(data, 'sha256');
      expect(sri).toMatch(/^sha256-[a-zA-Z0-9+/=]+$/);
    });
  });

  describe('projectNoise', () => {
    it('should add noise properties with _sk_ prefix', () => {
      const input = { a: 1 };
      const result = projectNoise(input);
      expect(result.a).toBe(1);
      const keys = Object.keys(result);
      expect(keys.length).toBeGreaterThan(1);
      expect(keys.some((k) => k.startsWith('_sk_'))).toBe(true);
    });

    it('should return non-objects or null immediately', () => {
      expect(projectNoise(null as never)).toBeNull();
      expect(projectNoise('string' as never)).toBe('string');
      expect(projectNoise(123 as never)).toBe(123);
    });
  });

  describe('generateHeaderFingerprint / generateTLSFingerprint', () => {
    it('should generate consistent header fingerprint based on headers', () => {
      const req = {
        headers: {
          'user-agent': 'Mozilla',
          accept: 'text/html',
          'accept-language': 'en-US',
          'accept-encoding': 'gzip',
          connection: 'keep-alive',
          'upgrade-insecure-requests': '1',
        },
      };
      const fp1 = generateHeaderFingerprint(req);
      const fp2 = generateHeaderFingerprint(req);
      expect(fp1).toBe(fp2);

      const req2 = { headers: {} };
      expect(generateHeaderFingerprint(req2)).toBeDefined();
      expect(generateHeaderFingerprint({})).toBeDefined();
    });
  });

  describe('analyzeDoSThreat', () => {
    it('should identify DoS threats from conflicting or suspicious headers', () => {
      const threat1 = {
        headers: {
          'transfer-encoding': 'chunked',
          'content-length': '123',
        },
      };
      expect(analyzeDoSThreat(threat1)).toBe(true);

      const threat2 = {
        method: 'POST',
        headers: {
          connection: 'keep-alive',
        },
      };
      expect(analyzeDoSThreat(threat2)).toBe(true);

      const safe = {
        method: 'GET',
        headers: {},
      };
      expect(analyzeDoSThreat(safe)).toBe(false);
      expect(analyzeDoSThreat({})).toBe(false);
    });
  });

  describe('SSRF Protection', () => {
    it('isPrivateOrInternalIP should identify private, loopback, link-local, and public IPs', () => {
      expect(isPrivateOrInternalIP('127.0.0.1')).toBe(true);
      expect(isPrivateOrInternalIP('10.0.0.1')).toBe(true);
      expect(isPrivateOrInternalIP('172.16.0.1')).toBe(true);
      expect(isPrivateOrInternalIP('192.168.1.1')).toBe(true);
      expect(isPrivateOrInternalIP('169.254.169.254')).toBe(true);
      expect(isPrivateOrInternalIP('100.64.0.1')).toBe(true);
      expect(isPrivateOrInternalIP('224.0.0.1')).toBe(true);
      expect(isPrivateOrInternalIP('8.8.8.8')).toBe(false);

      expect(isPrivateOrInternalIP('::1')).toBe(true);
      expect(isPrivateOrInternalIP('[::1]')).toBe(true);
      expect(isPrivateOrInternalIP('::')).toBe(true);
      expect(isPrivateOrInternalIP('::ffff:127.0.0.1')).toBe(true);
      expect(isPrivateOrInternalIP('fc00::1')).toBe(true);
      expect(isPrivateOrInternalIP('fe80::1')).toBe(true);
      expect(isPrivateOrInternalIP('ff02::1')).toBe(true);
      expect(isPrivateOrInternalIP('2001:4860:4860::8888')).toBe(false);
      expect(isPrivateOrInternalIP('not-an-ip')).toBe(true);
    });

    it('validateSafeOutboundUrl should enforce protocol, credentials, host, and IP rules', () => {
      expect(validateSafeOutboundUrl('https://api.example.com/data').hostname).toBe(
        'api.example.com',
      );
      expect(validateSafeOutboundUrl('http://api.example.com', { allowHttp: true }).protocol).toBe(
        'http:',
      );
      expect(() => validateSafeOutboundUrl('http://api.example.com')).toThrow(
        /Disallowed protocol/,
      );
      expect(() => validateSafeOutboundUrl('https://user:pass@api.example.com')).toThrow(
        /Embedded credentials/,
      );
      expect(() => validateSafeOutboundUrl('https://localhost/admin')).toThrow(
        /Disallowed internal hostname/,
      );
      expect(() => validateSafeOutboundUrl('https://169.254.169.254/latest/meta-data')).toThrow(
        /Private or internal IP/,
      );
      expect(() =>
        validateSafeOutboundUrl('https://evil.com', { allowedHosts: ['api.example.com'] }),
      ).toThrow(/allowedHosts/);
    });

    it('createSafeDnsLookup should allow public IPs and block private IPs', async () => {
      const lookup = createSafeDnsLookup();
      await expect(
        new Promise((resolve, reject) => {
          lookup('localhost', (err, address) => {
            if (err) reject(err);
            else resolve(address);
          });
        }),
      ).rejects.toThrow(/private\/internal IP/);

      await expect(
        new Promise((resolve, reject) => {
          lookup('nonexistent.invalid.example', { all: true }, (err, address) => {
            if (err) reject(err);
            else resolve(address);
          });
        }),
      ).rejects.toThrow();
    });

    it('safeFetch should fetch valid URLs, check DNS, and enforce maxBytes on headers and streams', async () => {
      const publicLookup = ((_host: string, _opts: unknown, cb?: unknown) => {
        const callback = (typeof _opts === 'function' ? _opts : cb) as (
          err: null,
          addrs: { address: string; family: number }[],
        ) => void;
        callback(null, [{ address: '93.184.216.34', family: 4 }]);
      }) as ReturnType<typeof createSafeDnsLookup>;

      const mockFetch = vi.fn().mockResolvedValue(
        new Response('ok', {
          status: 200,
          headers: { 'content-length': '2' },
        }),
      );
      vi.stubGlobal('fetch', mockFetch);

      const res = await safeFetch('https://api.example.com/health', { lookup: publicLookup });
      expect(res.status).toBe(200);
      expect(await res.text()).toBe('ok');
      expect(mockFetch).toHaveBeenCalledWith(
        'https://api.example.com/health',
        expect.objectContaining({ redirect: 'error' }),
      );

      // Rejects when DNS resolves to private IP
      const privateLookup = ((_host: string, _opts: unknown, cb?: unknown) => {
        const callback = (typeof _opts === 'function' ? _opts : cb) as (
          err: Error,
          addr: string,
        ) => void;
        callback(new Error('Security Error: DNS resolution returned a private/internal IP.'), '');
      }) as ReturnType<typeof createSafeDnsLookup>;
      await expect(
        safeFetch('https://rebind.example.com/', { lookup: privateLookup }),
      ).rejects.toThrow(/private\/internal IP/);

      // Rejects when streamed chunked body exceeds maxBytes (no Content-Length)
      mockFetch.mockResolvedValueOnce(new Response('0123456789abcdef', { status: 200 }));
      const streamed = await safeFetch('https://api.example.com/stream', {
        maxBytes: 5,
        lookup: publicLookup,
      });
      await expect(streamed.text()).rejects.toThrow(/maximum allowed size/);

      mockFetch.mockResolvedValueOnce(
        new Response('too big', {
          status: 200,
          headers: { 'content-length': '1000' },
        }),
      );
      await expect(
        safeFetch('https://api.example.com/large', { maxBytes: 100, lookup: publicLookup }),
      ).rejects.toThrow(/maximum allowed size/);

      vi.unstubAllGlobals();
    });

    it('should block open redirects and SSRF edge cases (Sprint 1 regressions)', () => {
      expect(isSafeRedirect('/\\evil.com')).toBe(false);
      expect(isSafeRedirect('javascript://ok.com/%0Aalert(1)', ['ok.com'])).toBe(false);
      expect(isSafeRedirect('https://user:pass@ok.com/', ['ok.com'])).toBe(false);

      expect(() => validateSafeOutboundUrl('https://localhost./admin')).toThrow(
        /Disallowed internal hostname/,
      );
      expect(isPrivateOrInternalIP('::127.0.0.1')).toBe(true);
      expect(isPrivateOrInternalIP('64:ff9b::7f00:1')).toBe(true);
      expect(isPrivateOrInternalIP('2002:7f00:1::')).toBe(true);
      expect(isPrivateOrInternalIP('198.18.0.1')).toBe(true);
    });
  });
});
