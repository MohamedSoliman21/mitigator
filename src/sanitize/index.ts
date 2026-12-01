import sanitizeHtmlLib from 'sanitize-html';

/**
 * Basic HTML escaping for common characters.
 */
export const escapeHtml = (input: string): string => {
  const map: Record<string, string> = {
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  };
  return input.replaceAll(/[&<>"']/g, (m) => map[m]!);
};

/**
 * Strips all HTML tags from a string using `sanitize-html`'s HTML5 parser
 * (immune to nested tag reconstruction and attribute `>` bypasses).
 *
 * Note: Per HTML5 parsing rules, non-visible executable tags (`<script>`, `<style>`)
 * and their inner text are discarded completely rather than leaving raw script text behind.
 */
export const stripTags = (input: string): string => {
  return sanitizeHtmlLib(input, {
    allowedTags: [],
    allowedAttributes: {},
    nonTextTags: [],
  });
};

/**
 * Safe CSS property patterns allowed when `style` attributes are permitted.
 * Blocks `url(...)`, `expression(...)`, `position: fixed/absolute` (UI redressing),
 * and external resource loading.
 */
export const SAFE_CSS_STYLES: Record<string, Record<string, RegExp[]>> = {
  '*': {
    color: [/^#[0-9a-fA-F]{3,8}$/, /^rgb\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*\)$/, /^[a-zA-Z]+$/],
    'background-color': [
      /^#[0-9a-fA-F]{3,8}$/,
      /^rgb\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*\)$/,
      /^[a-zA-Z]+$/,
    ],
    'text-align': [/^left$/, /^right$/, /^center$/, /^justify$/],
    'font-weight': [/^bold$/, /^normal$/, /^lighter$/, /^bolder$/, /^\d{3}$/],
    'font-style': [/^italic$/, /^normal$/, /^oblique$/],
    'text-decoration': [/^none$/, /^underline$/, /^line-through$/],
  },
};

/**
 * Standard allowlist for "clean" HTML sanitization.
 */
export const ALLOWLIST: Record<string, string[]> = {
  b: [],
  i: [],
  em: [],
  strong: [],
  p: ['style'],
  a: ['href', 'title', 'target'],
  ul: [],
  ol: [],
  li: [],
  br: [],
  span: ['style'],
};

/**
 * Robust HTML sanitizer.
 * Uses the industry-standard `sanitize-html` library with strict style and scheme filtering.
 */
export const sanitizeHtml = (
  html: string,
  rules: Record<string, string[]> = ALLOWLIST,
  allowedStyles: Record<string, Record<string, RegExp[]>> = SAFE_CSS_STYLES,
): string => {
  return sanitizeHtmlLib(html, {
    allowedTags: Object.keys(rules),
    allowedAttributes: rules,
    allowedStyles,
    allowedSchemes: ['http', 'https', 'mailto', 'tel'],
    allowProtocolRelative: false,
    enforceHtmlBoundary: true,
  });
};

/**
 * Defensive post-processor that namespaces 'id' and 'name' attributes to prevent DOM Clobbering attacks.
 * Attackers use clobbering to overwrite global variables (window.foo) by naming an element 'id=foo'.
 *
 * @param html The HTML string to process.
 * @param prefix The unique namespace prefix (default: sk-).
 */
export const preventDOMClobbering = (html: string, prefix: string = 'sk-'): string => {
  const attrRegex = /(\s(id|name)\s*=\s*)(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;

  return html.replaceAll(attrRegex, (_match, attrPrefix, _attrName, val1, val2, val3) => {
    const value = val1 || val2 || val3;

    let quote: string;
    if (val3) {
      quote = '';
    } else if (val1) {
      quote = '"';
    } else {
      quote = "'";
    }

    return `${attrPrefix}${quote}${prefix}${value}${quote}`;
  });
};

/**
 * Safe SVG & MathML sanitization using `sanitize-html`'s HTML5 parser.
 * Strips `<script>`, `<foreignObject>`, `<animate*>`, `<set>`, `<handler>`, `<discard>`,
 * all `on*` event handler attributes, and unsafe URL schemes on `href`/`xlink:href`.
 */
export const sanitizeMediaTags = (html: string): string => {
  return sanitizeHtmlLib(html, {
    allowedTags: [
      'svg',
      'g',
      'path',
      'circle',
      'ellipse',
      'rect',
      'line',
      'polyline',
      'polygon',
      'text',
      'tspan',
      'defs',
      'title',
      'desc',
      'math',
      'mi',
      'mn',
      'mo',
      'ms',
      'mtext',
      'mrow',
      'mfrac',
      'msqrt',
      'mroot',
      'msup',
      'msub',
      'msubsup',
    ],
    allowedAttributes: {
      '*': [
        'id',
        'class',
        'viewBox',
        'width',
        'height',
        'fill',
        'stroke',
        'stroke-width',
        'd',
        'cx',
        'cy',
        'r',
        'rx',
        'ry',
        'x',
        'y',
        'x1',
        'y1',
        'x2',
        'y2',
        'points',
        'transform',
        'xmlns',
      ],
    },
    allowedSchemes: ['http', 'https'],
    allowProtocolRelative: false,
    enforceHtmlBoundary: true,
    parser: {
      lowerCaseTags: true,
      lowerCaseAttributeNames: true,
    },
  });
};

/**
 * Validates if a string is a safe URL.
 * Rejects control characters, protocol-relative URLs (`//`), backslash authority bypasses (`/\`),
 * and any scheme outside `https:`, `http:`, `mailto:`, `tel:`.
 */
export const isSafeUrl = (url: string): boolean => {
  const trimmed = url.trim();
  // eslint-disable-next-line no-control-regex
  if (!trimmed || /[\x00-\x1f\x7f]/.test(trimmed)) return false;

  const allowedProtocols = ['https:', 'http:', 'mailto:', 'tel:'];
  try {
    const parsed = new URL(trimmed);
    return allowedProtocols.includes(parsed.protocol);
  } catch {
    if (trimmed.includes('\\')) return false;
    const low = trimmed.toLowerCase();
    return (
      !low.startsWith('javascript:') &&
      !low.startsWith('//') &&
      (low.startsWith('/') || low.startsWith('.'))
    );
  }
};

/**
 * Normalizes Unicode to NFKC and strips zero-width and bidirectional control characters
 * to defend against homograph and Trojan Source attacks.
 */
export const sanitizeUnicode = (input: string): string => {
  return input.normalize('NFKC').replaceAll(/[\u200B-\u200D\uFEFF\u202A-\u202E\u2066-\u2069]/g, '');
};
