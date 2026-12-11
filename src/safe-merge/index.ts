/**
 * Keys that can be used for prototype pollution attacks.
 */
const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/**
 * Checks if a value is a plain object (excluding arrays, Date, RegExp, Buffer, Map, Set, etc.).
 */
const isPlainObject = (val: unknown): val is Record<string, unknown> => {
  if (val === null || typeof val !== 'object' || Array.isArray(val)) return false;
  const proto = Object.getPrototypeOf(val);
  return proto === Object.prototype || proto === null;
};

const DEFAULT_MAX_DEPTH = 64;

/**
 * Deep merges source into target securely, preventing:
 * 1. Prototype pollution (recursive key filtering on both merged and newly-assigned branches)
 * 2. Infinite loops (true circular reference detection while allowing DAG shared references)
 * 3. Stack exhaustion (depth limit)
 *
 * @param target The target object to merge into.
 * @param source The source object to merge from.
 * @param seen WeakSet to track active ancestor objects for circular reference detection.
 * @param maxDepth Maximum recursion depth (default: 64).
 * @returns The merged object.
 */
export const merge = <T extends object, S extends object>(
  target: T,
  source: S,
  seen: WeakSet<object> = new WeakSet(),
  maxDepth: number = DEFAULT_MAX_DEPTH,
): T & S => {
  return mergeInternal(target, source, seen, 0, maxDepth);
};

const mergeInternal = <T extends object, S extends object>(
  target: T,
  source: S,
  seen: WeakSet<object>,
  depth: number,
  maxDepth: number,
): T & S => {
  if (depth > maxDepth) {
    throw new Error('Security Error: Maximum merge depth exceeded (DoS prevention).');
  }
  if (seen.has(source)) {
    throw new Error(
      'Security Error: Circular reference detected during deep merge (DoS prevention).',
    );
  }

  const output: Record<string, unknown> = {};
  if (isPlainObject(target)) {
    for (const key of Object.keys(target)) {
      if (DANGEROUS_KEYS.has(key)) continue;
      output[key] = (target as Record<string, unknown>)[key];
    }
  }

  if (isPlainObject(target) && isPlainObject(source)) {
    seen.add(source);
    try {
      for (const key of Object.keys(source)) {
        if (DANGEROUS_KEYS.has(key)) {
          continue;
        }

        const sourceValue = source[key];
        const targetValue = output[key];

        if (isPlainObject(sourceValue) && isPlainObject(targetValue)) {
          output[key] = mergeInternal(targetValue, sourceValue, seen, depth + 1, maxDepth);
        } else if (isPlainObject(sourceValue) || Array.isArray(sourceValue)) {
          // Recursively sanitize & clone newly assigned nested objects/arrays
          // so nested __proto__/constructor/prototype keys are never preserved.
          output[key] = sanitizeObjectInternal(sourceValue, seen, depth + 1, maxDepth);
        } else {
          output[key] = sourceValue;
        }
      }
    } finally {
      seen.delete(source);
    }
  }

  return output as T & S;
};

/**
 * Recursively removes prototype-related keys from an object or array to sanitize untrusted input.
 * Preserves non-plain built-in instances (`Date`, `RegExp`, `Buffer`, `Map`, `Set`) and allows
 * shared DAG references while rejecting true circular references.
 */
export const sanitizeObject = <T>(
  obj: T,
  seen: WeakSet<object> = new WeakSet(),
  maxDepth: number = DEFAULT_MAX_DEPTH,
): T => {
  return sanitizeObjectInternal(obj, seen, 0, maxDepth);
};

const sanitizeObjectInternal = <T>(
  obj: T,
  seen: WeakSet<object>,
  depth: number,
  maxDepth: number,
): T => {
  if (obj === null || typeof obj !== 'object') return obj;
  if (depth > maxDepth) {
    throw new Error('Security Error: Maximum sanitization depth exceeded (DoS prevention).');
  }

  if (seen.has(obj)) {
    throw new Error('Security Error: Circular reference detected during object sanitization.');
  }

  if (Array.isArray(obj)) {
    seen.add(obj);
    try {
      return obj.map((item) =>
        sanitizeObjectInternal(item, seen, depth + 1, maxDepth),
      ) as unknown as T;
    } finally {
      seen.delete(obj);
    }
  }

  if (!isPlainObject(obj)) {
    return obj;
  }

  seen.add(obj);
  try {
    const result: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(obj)) {
      if (DANGEROUS_KEYS.has(key)) continue;
      result[key] = sanitizeObjectInternal(value, seen, depth + 1, maxDepth);
    }
    return result as T;
  } finally {
    seen.delete(obj);
  }
};

/**
 * Deep freezes an object to prevent any modifications.
 * Safely handles circular references without stack overflow.
 */
export const deepFreeze = <T extends object>(obj: T, seen: WeakSet<object> = new WeakSet()): T => {
  if (obj === null || typeof obj !== 'object' || seen.has(obj)) {
    return obj;
  }
  seen.add(obj);
  for (const name of Object.getOwnPropertyNames(obj)) {
    const desc = Object.getOwnPropertyDescriptor(obj, name);
    if (!desc || !('value' in desc)) continue;
    const prop = desc.value;
    if (prop !== null && typeof prop === 'object' && !Object.isFrozen(prop)) {
      deepFreeze(prop, seen);
    }
  }
  return Object.freeze(obj);
};
