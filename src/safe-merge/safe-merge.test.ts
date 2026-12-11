import { describe, it, expect } from 'vitest';
import { merge, sanitizeObject, deepFreeze } from './index.js';

describe('Safe Merge Module', () => {
  describe('merge', () => {
    it('should deep merge plain objects safely', () => {
      const target = { a: 1, nested: { x: 10, y: 20 } };
      const source = { b: 2, nested: { y: 99, z: 30 } };
      expect(merge(target, source)).toEqual({ a: 1, b: 2, nested: { x: 10, y: 99, z: 30 } });
    });

    it('should strip top-level and nested prototype pollution keys even when target key is missing', () => {
      const malicious = JSON.parse(
        '{"__proto__":{"polluted":true},"nested":{"__proto__":{"isAdmin":true},"constructor":{"prototype":{"x":1}},"ok":42},"items":[{"__proto__":{"arrPolluted":true},"v":1}]}',
      );
      const merged = merge({}, malicious) as Record<string, unknown>;
      expect(Object.hasOwn(merged, '__proto__')).toBe(false);
      const nested = merged.nested as Record<string, unknown>;
      expect(Object.hasOwn(nested, '__proto__')).toBe(false);
      expect(Object.hasOwn(nested, 'constructor')).toBe(false);
      expect(nested.ok).toBe(42);
      expect(nested).not.toBe(malicious.nested);

      const items = merged.items as Array<Record<string, unknown>>;
      expect(Object.hasOwn(items[0], '__proto__')).toBe(false);
      expect(items[0].v).toBe(1);
    });

    it('should allow benign DAG shared references without false-positive circular errors', () => {
      const shared = { x: 1 };
      const result = merge({ a: {}, b: {} }, { a: shared, b: shared });
      expect(result).toEqual({ a: { x: 1 }, b: { x: 1 } });
    });

    it('should throw on true circular references', () => {
      const circular: Record<string, unknown> = { a: 1 };
      circular.self = circular;
      expect(() => merge({}, circular)).toThrow(/Circular reference/);
    });

    it('should throw when maximum depth is exceeded', () => {
      expect(() =>
        merge({ a: { b: { c: {} } } }, { a: { b: { c: { d: 1 } } } }, new WeakSet(), 2),
      ).toThrow(/Maximum merge depth/);
    });
  });

  describe('sanitizeObject', () => {
    it('should strip dangerous keys recursively and preserve built-in instances', () => {
      const now = new Date('2026-01-01T00:00:00Z');
      const input = Object.assign(JSON.parse('{"__proto__":{"a":1},"ok":"yes"}'), { date: now });
      const clean = sanitizeObject(input) as Record<string, unknown>;
      expect(Object.hasOwn(clean, '__proto__')).toBe(false);
      expect(clean.ok).toBe('yes');
      expect(clean.date).toBe(now);
    });

    it('should allow shared DAG references and reject circular references', () => {
      const shared = { v: 1 };
      expect(sanitizeObject({ a: shared, b: shared })).toEqual({ a: { v: 1 }, b: { v: 1 } });

      const cyc: Record<string, unknown> = {};
      cyc.self = cyc;
      expect(() => sanitizeObject(cyc)).toThrow(/Circular reference/);
    });
  });

  describe('deepFreeze', () => {
    it('should recursively freeze nested objects and handle circular references safely', () => {
      const obj: Record<string, unknown> = { a: { b: 1 } };
      obj.self = obj;
      const frozen = deepFreeze(obj);
      expect(Object.isFrozen(frozen)).toBe(true);
      expect(Object.isFrozen(frozen.a)).toBe(true);
    });
  });
});
