import { describe, it, expect, vi } from 'vitest';
import { nextJsMiddleware, fetchMiddleware, headers, safeJson, safeMerge } from './index.js';

describe('Edge Runtime Entrypoint (mitigator/edge)', () => {
  it('should expose Edge-safe headers, safeJson, and safeMerge', () => {
    expect(headers.generateNonce(16).length).toBeGreaterThan(0);
    expect(safeJson.parse('{"ok":true}')).toEqual({ ok: true });
    expect(safeMerge.merge({ a: 1 }, { b: 2 })).toEqual({ a: 1, b: 2 });
  });

  it('should apply headers and allow omitting COEP in nextJsMiddleware', () => {
    const set = vi.fn();
    const res = { headers: { set } };
    nextJsMiddleware({}, res, { headers: { 'Cross-Origin-Embedder-Policy': null } });
    expect(set).toHaveBeenCalledWith('X-Frame-Options', 'DENY');
    expect(set).not.toHaveBeenCalledWith('Cross-Origin-Embedder-Policy', expect.anything());
  });

  it('should ignore spoofed proxy headers when trustedProxyHops is 0 and rate-limit when configured', async () => {
    const isLimited = vi.fn().mockResolvedValueOnce(false).mockResolvedValueOnce(true);
    const req = new Request('https://example.com/api', {
      headers: { 'x-forwarded-for': '1.2.3.4', 'cf-connecting-ip': '5.6.7.8' },
    });

    const first = await fetchMiddleware(req, { rateLimit: true }, { isLimited });
    expect(first.blocked).toBeNull();
    expect(isLimited).toHaveBeenCalledWith('unknown');

    const second = await fetchMiddleware(
      req,
      { rateLimit: true, trustedProxyHops: 1 },
      { isLimited },
    );
    expect(second.blocked?.status).toBe(429);
    expect(isLimited).toHaveBeenLastCalledWith('1.2.3.4');
  });
});
