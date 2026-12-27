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
 * In v2.x, `stripExecutableContent` defaults to `false` (preserving inner text of
 * `<script>`/`<style>` for backward compatibility). Pass `{ stripExecutableContent: true }`
 * to discard executable tag contents completely (default in v3.0.0).
 */
export const stripTags = (
  input: string,
  options: { stripExecutableContent?: boolean } = {},
): string => {
  return sanitizeHtmlLib(input, {
    allowedTags: [],
    allowedAttributes: {},
    ...(options.stripExecutableContent ? {} : { nonTextTags: [] }),
  });
};

/**
 * Safe CSS property patterns allowed when `style` attributes are permitted.
 * Blocks `url(...)`, `expression(...)`, `position: fixed/absolute` (UI redressing),
 * and external resource loading.
 */
export const SAFE_CSS_STYLES: Record<string, Record<string, RegExp[]>> = Object.freeze({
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
});

/**
 * Standard allowlist for "clean" HTML sanitization (frozen).
 */
export const ALLOWLIST: Record<string, string[]> = Object.freeze({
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
});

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
 * Defensive post-processor that namespaces `id` and `name` attributes inside HTML tags
 * to prevent DOM Clobbering attacks (e.g. `<img/id="config">`, `<img src="x"id="config">`).
 *
 * Uses a tag-aware attribute scanner so plain text nodes are never mutated and valid
 * HTML5 attribute separators (`/` and adjacent quotes) cannot bypass namespacing.
 *
 * @param html The HTML string to process.
 * @param prefix The unique namespace prefix (default: `sk-`).
 */
export const preventDOMClobbering = (html: string, prefix: string = 'sk-'): string => {
  const rewriteTag = (tagBody: string): string => {
    // Preserve tag name at start of tagBody; scan attributes after tag name
    const tagNameMatch = /^([a-zA-Z][a-zA-Z0-9:-]*)/.exec(tagBody);
    if (!tagNameMatch) return tagBody;

    let out = tagNameMatch[0];
    let i = out.length;
    const len = tagBody.length;

    while (i < len) {
      // Consume whitespace or HTML5 '/' separator
      const sepStart = i;
      while (i < len && /[\s/]/.test(tagBody[i])) i++;
      out += tagBody.slice(sepStart, i);
      if (i >= len) break;

      // Read attribute name
      const nameStart = i;
      while (i < len && !/[\s=/>"']/.test(tagBody[i])) i++;
      const attrName = tagBody.slice(nameStart, i);
      if (!attrName) {
        out += tagBody[i];
        i++;
        continue;
      }

      // Optional whitespace around '='
      const ws1Start = i;
      while (i < len && /\s/.test(tagBody[i])) i++;
      const ws1 = tagBody.slice(ws1Start, i);

      if (i < len && tagBody[i] === '=') {
        i++; // consume '='
        const ws2Start = i;
        while (i < len && /\s/.test(tagBody[i])) i++;
        const ws2 = tagBody.slice(ws2Start, i);

        const isTarget = attrName.toLowerCase() === 'id' || attrName.toLowerCase() === 'name';
        if (i < len && (tagBody[i] === '"' || tagBody[i] === "'")) {
          const quote = tagBody[i];
          i++;
          const valStart = i;
          while (i < len && tagBody[i] !== quote) i++;
          const val = tagBody.slice(valStart, i);
          if (i < len && tagBody[i] === quote) i++;
          const nextVal =
            isTarget && val.length > 0 && !val.startsWith(prefix) ? `${prefix}${val}` : val;
          out += `${attrName}${ws1}=${ws2}${quote}${nextVal}${quote}`;
        } else {
          const valStart = i;
          while (i < len && !/[\s/>]/.test(tagBody[i])) i++;
          const val = tagBody.slice(valStart, i);
          const nextVal =
            isTarget && val.length > 0 && !val.startsWith(prefix) ? `${prefix}${val}` : val;
          out += `${attrName}${ws1}=${ws2}${nextVal}`;
        }
      } else {
        out += `${attrName}${ws1}`;
      }
    }
    return out;
  };

  let result = '';
  let i = 0;
  while (i < html.length) {
    if (html[i] === '<') {
      if (html.startsWith('<!--', i)) {
        const endComment = html.indexOf('-->', i + 4);
        if (endComment === -1) {
          result += html.slice(i);
          break;
        }
        result += html.slice(i, endComment + 3);
        i = endComment + 3;
        continue;
      }
      // Find matching '>' outside quotes
      let j = i + 1;
      let quote: string | null = null;
      while (j < html.length) {
        const ch = html[j];
        if (quote) {
          if (ch === quote) quote = null;
        } else if (ch === '"' || ch === "'") {
          quote = ch;
        } else if (ch === '>') {
          break;
        }
        j++;
      }
      if (j < html.length && html[j] === '>') {
        const inner = html.slice(i + 1, j);
        result += `<${rewriteTag(inner)}>`;
        i = j + 1;
        continue;
      }
    }
    result += html[i];
    i++;
  }
  return result;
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
        'viewbox',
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
    transformTags: {
      '*': (tagName, attribs) => {
        const cleaned = { ...attribs };
        if (cleaned.fill && /url\s*\(/i.test(cleaned.fill)) delete cleaned.fill;
        if (cleaned.stroke && /url\s*\(/i.test(cleaned.stroke)) delete cleaned.stroke;
        return { tagName, attribs: cleaned };
      },
    },
    parser: {
      lowerCaseTags: true,
      lowerCaseAttributeNames: true,
    },
  });
};

/**
 * Validates if a string is a safe URL.
 * Rejects control characters, protocol-relative URLs (`//`), backslash authority bypasses (`/\`),
 * embedded credentials (`user:pass@`), and any scheme outside `https:`, `http:`, `mailto:`, `tel:`.
 */
export const isSafeUrl = (url: string): boolean => {
  if (typeof url !== 'string') return false;
  const trimmed = url.trim();
  // eslint-disable-next-line no-control-regex
  if (!trimmed || /[\x00-\x1f\x7f]/.test(trimmed) || trimmed.includes('\\')) return false;

  const allowedProtocols = ['https:', 'http:', 'mailto:', 'tel:'];
  try {
    const parsed = new URL(trimmed);
    if (parsed.username || parsed.password) return false;
    return allowedProtocols.includes(parsed.protocol);
  } catch {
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
