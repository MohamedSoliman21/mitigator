import { describe, it, expect } from 'vitest';
import {
  escapeHtml,
  stripTags,
  sanitizeHtml,
  preventDOMClobbering,
  sanitizeMediaTags,
  isSafeUrl,
} from './index.js';

describe('Sanitization Module', () => {
  describe('escapeHtml', () => {
    it('should escape basic HTML characters', () => {
      expect(escapeHtml('<script>alert("XSS")</script>')).toBe(
        '&lt;script&gt;alert(&quot;XSS&quot;)&lt;/script&gt;',
      );
      expect(escapeHtml("' OR 1=1 --")).toBe('&#39; OR 1=1 --');
      expect(escapeHtml('foo & bar')).toBe('foo &amp; bar');
    });

    it('should return empty string for empty input', () => {
      expect(escapeHtml('')).toBe('');
    });
  });

  describe('stripTags', () => {
    it('should strip all HTML tags', () => {
      expect(stripTags('<p>Hello <b>World</b>!</p>')).toBe('Hello World!');
      expect(stripTags('<script>alert(1)</script>')).toBe('alert(1)');
    });

    it('should handle nested tags and prevent double-bracket tag reconstruction', () => {
      expect(stripTags('<div><span>nested</span></div>')).toBe('nested');
      expect(stripTags('<<script>script>alert(1)<</script>/script>')).not.toContain('<script>');
    });
  });

  describe('sanitizeHtml', () => {
    it('should allow whitelisted tags and safe CSS styles', () => {
      const input =
        '<p style="color:red">Hello <a href="https://example.com" title="link">World</a></p>';
      const sanitized = sanitizeHtml(input);
      expect(sanitized).toContain('<p style="color:red">');
      expect(sanitized).toContain('<a href="https://example.com" title="link">');
    });

    it('should strip dangerous CSS expressions and external url() styles', () => {
      const input =
        '<p style="background:url(javascript:alert(1)); position:fixed; color:red">Text</p>';
      const sanitized = sanitizeHtml(input);
      expect(sanitized).toBe('<p style="color:red">Text</p>');
    });

    it.each([
      {
        name: 'dangerous scripts and event handlers',
        input: '<p onclick="alert(1)">Text</p><script>evil()</script>',
        expected: '<p>Text</p>',
      },
      {
        name: 'malicious href protocols',
        input: '<a href="javascript:alert(1)">Link</a>',
        expected: '<a>Link</a>',
      },
      {
        name: 'unknown tags',
        input: '<unknown>Tag</unknown>',
        expected: 'Tag',
      },
    ])('should block $name', ({ input, expected }) => {
      expect(sanitizeHtml(input)).toBe(expected);
    });
  });

  describe('preventDOMClobbering', () => {
    it('should prefix id and name attributes', () => {
      const input = '<div id="foo" name="bar"></div>';
      const sanitized = preventDOMClobbering(input, 'test-');
      expect(sanitized).toBe('<div id="test-foo" name="test-bar"></div>');
    });

    it.each([
      {
        name: 'default prefix sk-',
        input: '<div id="foo"></div>',
        expected: '<div id="sk-foo"></div>',
      },
      { name: 'single quotes', input: "<div id='foo'></div>", expected: "<div id='sk-foo'></div>" },
      { name: 'no quotes', input: '<div id=foo></div>', expected: '<div id=sk-foo></div>' },
      {
        name: 'HTML5 slash separator bypass',
        input: '<img/id="config">',
        expected: '<img/id="sk-config">',
      },
      {
        name: 'adjacent closing quote bypass',
        input: '<img src="x"id="config">',
        expected: '<img src="x"id="sk-config">',
      },
      {
        name: 'empty id preserved without corruption',
        input: '<div id=""></div>',
        expected: '<div id=""></div>',
      },
      {
        name: 'plain text nodes untouched',
        input: '<p>my id=foo</p>',
        expected: '<p>my id=foo</p>',
      },
    ])('should handle $name', ({ input, expected }) => {
      expect(preventDOMClobbering(input)).toBe(expected);
    });
  });

  describe('sanitizeMediaTags', () => {
    it('should remove dangerous SVG elements', () => {
      const input = '<svg><script>alert(1)</script><circle cx="50" cy="50" r="40" /></svg>';
      const sanitized = sanitizeMediaTags(input);
      expect(sanitized).not.toContain('<script>');
      expect(sanitized).toContain('<circle cx="50" cy="50" r="40">');
    });

    it('should strip unclosed script tags and event handlers like onload', () => {
      expect(sanitizeMediaTags('<svg><script>alert(1)//</svg>')).not.toContain('alert(1)');
      expect(sanitizeMediaTags('<svg onload="alert(1)"><circle r="5" /></svg>')).not.toContain(
        'onload',
      );
    });

    it('should remove animate tags', () => {
      const input = '<animate attributeName="href" values="javascript:alert(1)" />';
      const sanitized = sanitizeMediaTags(input);
      expect(sanitized).toBe('');
    });
  });

  describe('isSafeUrl', () => {
    it('should allow safe protocols', () => {
      expect(isSafeUrl('https://google.com')).toBe(true);
      expect(isSafeUrl('mailto:user@example.com')).toBe(true);
      expect(isSafeUrl('tel:+123456789')).toBe(true);
    });

    it('should block javascript: protocol', () => {
      expect(isSafeUrl('javascript:alert(1)')).toBe(false);
      expect(isSafeUrl(' JAVASCRIPT:alert(1)')).toBe(false);
    });

    it('should block backslash and control-character bypasses', () => {
      expect(isSafeUrl('/\\evil.com')).toBe(false);
      expect(isSafeUrl('https://example.com/\nfoo')).toBe(false);
    });

    it('should allow relative paths', () => {
      expect(isSafeUrl('/path/to/resource')).toBe(true);
      expect(isSafeUrl('./local')).toBe(true);
    });

    it('should block data: and blob: (not in whitelist)', () => {
      expect(isSafeUrl('data:text/html,evil')).toBe(false);
    });
  });
});
