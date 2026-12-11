import { Buffer } from 'node:buffer';

const HEX_REGEX = /^[0-9a-f]+$/i;

/**
 * Strictly decodes a hexadecimal string into a `Buffer`.
 *
 * Unlike `Buffer.from(str, 'hex')`, which silently stops at the first non-hex character
 * and truncates the result, this helper rejects any string that is empty, has odd length,
 * contains non-hex characters, or does not match `expectedBytes` (when specified).
 *
 * @internal
 */
export const decodeHexStrict = (value: string, expectedBytes?: number): Buffer | null => {
  if (typeof value !== 'string' || value.length === 0 || value.length % 2 !== 0) {
    return null;
  }
  if (!HEX_REGEX.test(value)) {
    return null;
  }
  const buf = Buffer.from(value, 'hex');
  if (expectedBytes !== undefined && buf.length !== expectedBytes) {
    return null;
  }
  return buf;
};
