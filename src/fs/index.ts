import { resolve, relative, isAbsolute, sep } from 'node:path';

export interface MagicSignature {
  bytes: number[];
  offset?: number;
  secondary?: { offset: number; bytes: number[] };
}

/**
 * Standard Magic Numbers for common file types.
 * Note: For offset-aware formats (`MP4`, `WEBP`, `WAV`), prefer {@link MAGIC_SIGNATURES}.
 */
export const MAGIC_NUMBERS = {
  PNG: [0x89, 0x50, 0x4e, 0x47],
  JPEG: [0xff, 0xd8, 0xff],
  PDF: [0x25, 0x50, 0x44, 0x46],
  GIF: [0x47, 0x49, 0x46, 0x38],
  WEBP: [0x52, 0x49, 0x46, 0x46],
  ZIP: [0x50, 0x4b, 0x03, 0x04],
  WASM: [0x00, 0x61, 0x73, 0x6d],
  MP4: [0x66, 0x74, 0x79, 0x70],
  WAV: [0x52, 0x49, 0x46, 0x46],
};

/**
 * Offset-aware Magic Signatures for accurate file type verification.
 * Distinguishes `WEBP` (`RIFF` + `WEBP` at offset 8) from `WAV` (`RIFF` + `WAVE` at offset 8)
 * and checks `MP4` (`ftyp`) at ISO BMFF byte offset 4.
 */
export const MAGIC_SIGNATURES: Record<keyof typeof MAGIC_NUMBERS, MagicSignature> = {
  PNG: { bytes: [0x89, 0x50, 0x4e, 0x47] },
  JPEG: { bytes: [0xff, 0xd8, 0xff] },
  PDF: { bytes: [0x25, 0x50, 0x44, 0x46] },
  GIF: { bytes: [0x47, 0x49, 0x46, 0x38] },
  WEBP: {
    bytes: [0x52, 0x49, 0x46, 0x46],
    secondary: { offset: 8, bytes: [0x57, 0x45, 0x42, 0x50] },
  },
  ZIP: { bytes: [0x50, 0x4b, 0x03, 0x04] },
  WASM: { bytes: [0x00, 0x61, 0x73, 0x6d] },
  MP4: { offset: 4, bytes: [0x66, 0x74, 0x79, 0x70] },
  WAV: {
    bytes: [0x52, 0x49, 0x46, 0x46],
    secondary: { offset: 8, bytes: [0x57, 0x41, 0x56, 0x45] },
  },
};

/**
 * Resolves a path relative to a root directory and ensures it doesn't escape the root.
 *
 * Note: This operates lexically on path strings. If the directory may contain untrusted
 * symlinks, use {@link resolveSafeRealPath} or {@link safeRead} to also verify canonical
 * symlink targets on disk.
 */
export const resolveSafePath = (rootDir: string, userInputPath: string): string => {
  if (userInputPath.includes('\0') || rootDir.includes('\0')) {
    throw new Error('Security Error: Null byte injection detected in path.');
  }

  const absoluteRoot = resolve(rootDir);
  const resolvedPath = resolve(absoluteRoot, userInputPath);

  const relativePath = relative(absoluteRoot, resolvedPath);

  if (relativePath === '..' || relativePath.startsWith(`..${sep}`) || isAbsolute(relativePath)) {
    throw new Error('Security Error: Path traversal attempt detected.');
  }

  return resolvedPath;
};

/**
 * Resolves the canonical physical path on disk (following symlinks via `fs.realpath`)
 * and verifies that the target stays strictly within `rootDir`.
 *
 * Defends against both lexical path traversal (`../`) and symlink escape attacks.
 */
export const resolveSafeRealPath = async (
  rootDir: string,
  userInputPath: string,
): Promise<string> => {
  const lexicalTarget = resolveSafePath(rootDir, userInputPath);
  const fs = await import('node:fs/promises');
  const [realRoot, realTarget] = await Promise.all([
    fs.realpath(resolve(rootDir)),
    fs.realpath(lexicalTarget),
  ]);

  const relativeReal = relative(realRoot, realTarget);
  if (relativeReal === '..' || relativeReal.startsWith(`..${sep}`) || isAbsolute(relativeReal)) {
    throw new Error('Security Error: Symlink path traversal attempt detected.');
  }

  return realTarget;
};

/**
 * Verifies that a file's magic numbers match the expected type.
 * This is much more secure than trusting file extensions or MIME types.
 *
 * @param filePath The path to the file.
 * @param expectedMagic The array of bytes to match.
 * @returns true if the file matches.
 */
export const verifyMagicNumber = async (
  filePath: string,
  expectedMagic: number[] | MagicSignature,
): Promise<boolean> => {
  const sig: MagicSignature = Array.isArray(expectedMagic)
    ? { bytes: expectedMagic, offset: 0 }
    : expectedMagic;
  if (sig.bytes.length === 0) return false;

  const primaryOffset = sig.offset ?? 0;
  const primaryEnd = primaryOffset + sig.bytes.length;
  const secondaryEnd = sig.secondary ? sig.secondary.offset + sig.secondary.bytes.length : 0;
  const neededBytes = Math.max(primaryEnd, secondaryEnd);

  const fs = await import('node:fs/promises');
  const handle = await fs.open(filePath, 'r');
  try {
    const buffer = Buffer.alloc(neededBytes);
    const { bytesRead } = await handle.read(buffer, 0, neededBytes, 0);
    if (bytesRead < neededBytes) return false;

    const primaryMatches = sig.bytes.every((byte, index) => buffer[primaryOffset + index] === byte);
    if (!primaryMatches) return false;

    if (sig.secondary) {
      const secOff = sig.secondary.offset;
      return sig.secondary.bytes.every((byte, index) => buffer[secOff + index] === byte);
    }
    return true;
  } finally {
    await handle.close();
  }
};

export interface SafeReadOptions {
  /** Optional maximum file size in bytes (DoS protection). */
  maxBytes?: number;
}

/**
 * Safely reads a file from a root-locked directory.
 * Resolves canonical symlinks via `resolveSafeRealPath`, opens the file descriptor once
 * with `O_NOFOLLOW` (mitigating symlink TOCTOU races), verifies it is a regular file,
 * and enforces a streaming `maxBytes` cap directly on the open file handle.
 */
export const safeRead = async (
  rootDir: string,
  filePath: string,
  options: SafeReadOptions = {},
): Promise<string> => {
  const fs = await import('node:fs/promises');
  const { constants } = await import('node:fs');
  const safePath = await resolveSafeRealPath(rootDir, filePath);
  const flags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0);
  const handle = await fs.open(safePath, flags);
  try {
    const stat = await handle.stat();
    if (!stat.isFile()) {
      throw new Error('Security Error: Target path is not a regular file.');
    }
    if (options.maxBytes !== undefined && stat.size > options.maxBytes) {
      throw new Error(
        `Security Error: File exceeds maximum allowed size of ${options.maxBytes} bytes.`,
      );
    }
    if (options.maxBytes === undefined) {
      return await handle.readFile({ encoding: 'utf8' });
    }

    const chunks: Buffer[] = [];
    const chunkSize = Math.min(64 * 1024, Math.max(1024, options.maxBytes + 1));
    let totalBytes = 0;
    let position = 0;
    while (true) {
      const buf = Buffer.alloc(chunkSize);
      const { bytesRead } = await handle.read(buf, 0, chunkSize, position);
      if (bytesRead === 0) break;
      totalBytes += bytesRead;
      if (totalBytes > options.maxBytes) {
        throw new Error(
          `Security Error: File exceeds maximum allowed size of ${options.maxBytes} bytes.`,
        );
      }
      chunks.push(buf.subarray(0, bytesRead));
      position += bytesRead;
    }
    return Buffer.concat(chunks, totalBytes).toString('utf8');
  } finally {
    await handle.close();
  }
};

/**
 * Checks if a path is safe (within the root) without throwing.
 */
export const isPathSafe = (rootDir: string, filePath: string): boolean => {
  try {
    resolveSafePath(rootDir, filePath);
    return true;
  } catch {
    return false;
  }
};

const WINDOWS_RESERVED_NAMES = /^(con|prn|aux|nul|com[0-9]|lpt[0-9]|conin\$|conout\$)$/i;
const MAX_FILENAME_LENGTH = 255;

/**
 * Sanitizes an untrusted filename by stripping control characters, bidi overrides,
 * path separators, Windows-illegal/ADS characters, leading/trailing dots/spaces,
 * reserved device names, and capping length to 255 characters.
 */
export const sanitizeFilename = (filename: string): string => {
  let cleaned = filename
    // eslint-disable-next-line no-control-regex
    .replaceAll(/[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/g, '')
    .replaceAll(/[\\/:*?"<>|]/g, '_');

  // Loop trimming whitespace and dots until stable so inputs like '. .. .' cannot collapse to '..'
  let prev = '';
  while (cleaned !== prev) {
    prev = cleaned;
    cleaned = cleaned.trim();
    while (cleaned.startsWith('.')) cleaned = cleaned.slice(1);
    while (cleaned.endsWith('.')) cleaned = cleaned.slice(0, -1);
  }

  if (cleaned.length > MAX_FILENAME_LENGTH) {
    cleaned = cleaned.slice(0, MAX_FILENAME_LENGTH).trim();
  }

  const baseName = cleaned.split('.')[0]?.trim() ?? '';
  if (!cleaned || cleaned === '.' || cleaned === '..' || WINDOWS_RESERVED_NAMES.test(baseName)) {
    return `file_${cleaned && cleaned !== '.' && cleaned !== '..' ? cleaned : 'unnamed'}`;
  }
  return cleaned;
};

export interface ArchiveEntryMetadata {
  path: string;
  compressedSize: number;
  uncompressedSize: number;
  /** Set `true` if the archive entry is a symbolic link (always rejected). */
  isSymlink?: boolean;
}

export interface ValidateArchiveOptions {
  maxCompressionRatio?: number;
  maxTotalUncompressedBytes?: number;
  maxEntryCount?: number;
}

/**
 * Validates archive entries against Zip-Slip path traversal, symlink entries,
 * invalid/NaN sizes, and decompression bombs (ratio, total size, and entry count).
 */
export const validateArchiveEntries = (
  entries: ArchiveEntryMetadata[],
  rootDir: string,
  maxCompressionRatioOrOptions: number | ValidateArchiveOptions = 100,
): boolean => {
  const opts: ValidateArchiveOptions =
    typeof maxCompressionRatioOrOptions === 'number'
      ? { maxCompressionRatio: maxCompressionRatioOrOptions }
      : maxCompressionRatioOrOptions;
  const maxCompressionRatio = opts.maxCompressionRatio ?? 100;
  const maxTotalUncompressedBytes = opts.maxTotalUncompressedBytes ?? 100 * 1024 * 1024;
  const maxEntryCount = opts.maxEntryCount ?? 10_000;

  if (entries.length > maxEntryCount) return false;

  let totalUncompressed = 0;
  for (const entry of entries) {
    if (entry.isSymlink) return false;
    if (!isPathSafe(rootDir, entry.path)) return false;
    if (
      !Number.isFinite(entry.compressedSize) ||
      !Number.isFinite(entry.uncompressedSize) ||
      entry.compressedSize < 0 ||
      entry.uncompressedSize < 0
    ) {
      return false;
    }

    totalUncompressed += entry.uncompressedSize;
    if (totalUncompressed > maxTotalUncompressedBytes) return false;

    if (entry.compressedSize > 0) {
      const ratio = entry.uncompressedSize / entry.compressedSize;
      if (ratio > maxCompressionRatio) return false;
    } else if (entry.uncompressedSize > 0) {
      return false;
    }
  }
  return true;
};
