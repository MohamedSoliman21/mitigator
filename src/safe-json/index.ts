import { Buffer } from 'node:buffer';

const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const DEFAULT_MAX_BYTES = 1024 * 1024; // 1 MiB

/**
 * Linear O(n) pre-parse nesting depth scanner for JSON strings.
 * Prevents deeply nested JSON payloads from blowing the V8 call stack inside `JSON.parse`.
 */
const exceedsJsonDepth = (text: string, maxDepth: number): boolean => {
  let depth = 0;
  let inString = false;
  let escaped = false;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
    } else if (ch === '{' || ch === '[') {
      depth++;
      if (depth > maxDepth) return true;
    } else if (ch === '}' || ch === ']') {
      depth--;
    }
  }
  return false;
};

/**
 * Prototype pollution safe JSON parsing with pre-parse byte-size and depth limiting
 * to prevent "JSON Depth" or "Billion Laughs" style DoS attacks.
 */
export const parse = <T = unknown>(
  text: string,
  maxDepth: number = 10,
  maxBytes: number = DEFAULT_MAX_BYTES,
): T => {
  if (Buffer.byteLength(text, 'utf8') > maxBytes) {
    throw new Error('Security Error: JSON payload exceeds maximum allowed size (DoS protection).');
  }
  if (exceedsJsonDepth(text, maxDepth)) {
    throw new Error('Security Error: JSON depth limit exceeded (DoS protection).');
  }

  const obj = JSON.parse(text, (key, value) => {
    if (DANGEROUS_KEYS.has(key)) {
      return undefined;
    }
    return value;
  });

  if (getDepth(obj) > maxDepth) {
    throw new Error('Security Error: JSON depth limit exceeded (DoS protection).');
  }

  return obj as T;
};

/**
 * Calculates the maximum depth of an object iteratively to detect nested-complexity attacks.
 * Safely handles circular references without stack overflow.
 */
export const getDepth = (obj: unknown): number => {
  if (obj === null || typeof obj !== 'object') return 0;

  const seen = new WeakSet<object>();
  const stack: Array<{ value: object; depth: number }> = [{ value: obj, depth: 1 }];
  let max = 1;

  while (stack.length > 0) {
    const current = stack.pop()!;
    if (seen.has(current.value)) continue;
    seen.add(current.value);

    if (current.depth > max) max = current.depth;

    for (const key of Object.keys(current.value)) {
      const child = (current.value as Record<string, unknown>)[key];
      if (child !== null && typeof child === 'object' && !seen.has(child)) {
        stack.push({ value: child, depth: current.depth + 1 });
      }
    }
  }

  return max;
};

/**
 * Iteratively checks an object for prototype pollution keys (including non-enumerable own keys).
 * Safely handles circular references without stack overflow.
 */
export const containsPollution = (obj: unknown): boolean => {
  if (obj === null || typeof obj !== 'object') return false;

  const seen = new WeakSet<object>();
  const stack: object[] = [obj];

  while (stack.length > 0) {
    const current = stack.pop()!;
    if (seen.has(current)) continue;
    seen.add(current);

    for (const key of Object.getOwnPropertyNames(current)) {
      if (DANGEROUS_KEYS.has(key)) {
        return true;
      }
      const desc = Object.getOwnPropertyDescriptor(current, key);
      if (!desc || !('value' in desc)) continue;
      const child = desc.value;
      if (child !== null && typeof child === 'object' && !seen.has(child)) {
        stack.push(child);
      }
    }
  }

  return false;
};
