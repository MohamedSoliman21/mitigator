import { Buffer } from 'node:buffer';
import {
  randomBytes,
  createHash,
  scrypt,
  timingSafeEqual,
  createHmac,
  createCipheriv,
  createDecipheriv,
  hkdfSync,
  generateKeyPairSync,
  sign as cryptoSign,
  verify as cryptoVerify,
  diffieHellman,
  createPrivateKey,
  createPublicKey,
} from 'node:crypto';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { cpus } from 'node:os';
import { getTelemetryProvider } from '../utils/telemetry.js';
import { parse as safeJsonParse } from '../safe-json/index.js';
import { decodeHexStrict } from '../utils/hex.js';
import type { ScryptOptions } from 'node:crypto';

const scryptAsync = promisify(scrypt) as (
  password: string | Buffer,
  salt: string | Buffer,
  keylen: number,
  options?: ScryptOptions,
) => Promise<Buffer>;

// Dynamically construct filename for pure ES module runtime compatibility
const getFilename = (): string => {
  return fileURLToPath(import.meta.url);
};

/**
 * Bounded semaphore that caps the number of concurrently running Worker Threads.
 *
 * Without this guard, `runIsolatedCrypto` would spawn a new OS thread for every
 * call, allowing a high-concurrency burst to exhaust system resources (DoS).
 * Tasks that arrive when the pool is full are queued and drained FIFO as slots free.
 *
 * Default concurrency: `max(2, cpus - 1)` — leaves one core for the event loop.
 */
class BoundedWorkerSemaphore {
  private active = 0;
  private readonly queue: Array<() => void> = [];
  private readonly maxConcurrent: number;

  constructor(maxConcurrent: number = Math.max(2, cpus().length - 1)) {
    this.maxConcurrent = maxConcurrent;
  }

  async run<T>(task: () => Promise<T>): Promise<T> {
    /* v8 ignore next 3 */
    if (this.active >= this.maxConcurrent) {
      // Park the caller until a slot is freed
      await new Promise<void>((resolve) => this.queue.push(resolve));
    }
    this.active++;
    try {
      return await task();
    } finally {
      this.active--;
      // Drain the next queued caller if one is waiting
      const next = this.queue.shift();
      if (next) next();
    }
  }
}

/** Module-level singleton — shared across all runIsolatedCrypto calls. */
const workerPool = new BoundedWorkerSemaphore();

/** Internal marker used to identify workers spawned by Mitigator itself. */
export const MITIGATOR_WORKER_MARKER = '__mitigator_crypto_worker_v1__';

/**
 * Runs a high-CPU cryptographic function in a separate Worker Thread.
 * Concurrency is bounded by the module-level `workerPool` semaphore, preventing
 * unbounded thread allocation under high load.
 *
 * Note: Workers are still spawned on-demand (not persistent). For extremely
 * high-throughput workloads consider replacing this with a persistent pool
 * library such as Piscina.
 */
export const runIsolatedCrypto = async <T = unknown>(
  functionName: string,
  args: unknown[],
): Promise<T> => {
  return workerPool.run(async () => {
    getTelemetryProvider().onWorkerSpawned?.(functionName);
    const { Worker } = await import('node:worker_threads');
    return new Promise((resolve, reject) => {
      const worker = new Worker(getFilename(), {
        workerData: { __mitigator: MITIGATOR_WORKER_MARKER, functionName, args },
      });
      worker.on('message', (msg) => {
        if (msg?.status === 'success') {
          resolve(msg.result !== undefined ? msg.result : msg);
        } else {
          reject(new Error(msg?.error || 'Worker execution failed.'));
        }
      });
      worker.on('error', reject);
      worker.on('exit', (code) => {
        if (code !== 0) reject(new Error(`Worker stopped with exit code ${code}`));
      });
    });
  });
};

// Constant-time Galois Field GF(256) arithmetic over primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d).
// Uses bit-wise carryless multiplication to avoid secret-dependent table-lookup cache-timing leaks.
const gfMul = (a: number, b: number): number => {
  let p = 0;
  let aa = a & 0xff;
  let bb = b & 0xff;
  for (let i = 0; i < 8; i++) {
    const mask = -(bb & 1);
    p ^= aa & mask;
    const hiBit = aa & 0x80;
    aa = (aa << 1) & 0xff;
    aa ^= hiBit ? 0x1d : 0;
    bb >>>= 1;
  }
  return p & 0xff;
};

// Fermat's Little Theorem in GF(2^8): a^(-1) = a^254 (constant-time exponentiation)
const gfInv = (a: number): number => {
  if ((a & 0xff) === 0) throw new Error('Division by zero in GF(256)');
  let res = 1;
  let base = a & 0xff;
  let exp = 254;
  while (exp > 0) {
    if (exp & 1) res = gfMul(res, base);
    base = gfMul(base, base);
    exp >>>= 1;
  }
  return res;
};

const gfDiv = (a: number, b: number): number => {
  return gfMul(a, gfInv(b));
};

const evaluatePolynomial = (coefficients: number[], x: number): number => {
  let result = 0;
  let power = 1;
  for (const coeff of coefficients) {
    result ^= gfMul(coeff, power);
    power = gfMul(power, x);
  }
  return result;
};

/**
 * Implements Shamir's Secret Sharing (SSS) over GF(256) with constant-time field arithmetic
 * to split a secret into `sharesCount` shares where any `threshold` shares reconstruct it.
 *
 * Note: This is standard (non-verifiable) SSS — it does not include Feldman/Pedersen share
 * commitments. Callers requiring share authenticity should authenticate shares with HMAC/AEAD.
 *
 * @param secret The master secret string or buffer.
 * @param sharesCount Total number of shares (M, integer 1..255).
 * @param threshold Minimum number of shares required to reconstruct (N, integer 1..M).
 */
export const splitSecret = (
  secret: string | Buffer,
  sharesCount: number,
  threshold: number,
): string[] => {
  if (!Number.isInteger(sharesCount) || !Number.isInteger(threshold)) {
    throw new TypeError('sharesCount and threshold must be integers.');
  }
  if (threshold > sharesCount) throw new Error('Threshold cannot be greater than sharesCount.');
  if (threshold < 1) throw new Error('Threshold must be at least 1.');
  if (sharesCount > 255)
    throw new Error('Shamir Secret Sharing GF(256) supports up to 255 shares.');

  const secretBuffer = Buffer.isBuffer(secret) ? secret : Buffer.from(secret);

  const secretLen = secretBuffer.length;
  const shareBuffers = Array.from({ length: sharesCount }, () => Buffer.alloc(secretLen));
  const randomCoeffs = threshold > 1 ? randomBytes(secretLen * (threshold - 1)) : Buffer.alloc(0);
  let randOffset = 0;

  for (let byteIdx = 0; byteIdx < secretLen; byteIdx++) {
    const s = secretBuffer[byteIdx];
    const coefficients = [s];
    for (let k = 1; k < threshold; k++) {
      coefficients.push(randomCoeffs[randOffset++]);
    }

    // Evaluate for each share at x = i + 1 (since x = 0 gives the secret itself)
    for (let i = 0; i < sharesCount; i++) {
      shareBuffers[i][byteIdx] = evaluatePolynomial(coefficients, i + 1);
    }
  }

  return shareBuffers.map((buf, i) => `${i + 1}:${buf.toString('hex')}`);
};

/**
 * Reconstructs a master secret from N-of-M Shamir's Secret Sharing shares.
 *
 * @param shares Array of hex-encoded shares formatted as 'x:hex_payload'.
 */
export const reconstructSecret = (shares: string[]): Buffer => {
  if (shares.length === 0) throw new Error('No shares provided.');

  const seenX = new Set<number>();
  const parsedShares = shares.map((s) => {
    const colonIdx = s.indexOf(':');
    if (colonIdx === -1) throw new Error('Invalid share format.');
    const xStr = s.slice(0, colonIdx);
    const hex = s.slice(colonIdx + 1);
    if (!/^\d+$/.test(xStr)) throw new Error('Invalid share index.');
    const x = Number.parseInt(xStr, 10);
    if (x < 1 || x > 255 || seenX.has(x)) {
      throw new Error('Invalid or duplicate share index (must be unique integer 1..255).');
    }
    seenX.add(x);
    const y = hex.length === 0 ? Buffer.alloc(0) : decodeHexStrict(hex);
    if (!y) throw new Error('Invalid share hex payload.');
    return { x, y };
  });

  const secretLen = parsedShares[0].y.length;
  if (parsedShares.some((s) => s.y.length !== secretLen)) {
    throw new Error('All shares must have identical byte lengths.');
  }

  const secretBuffer = Buffer.alloc(secretLen);

  for (let byteIdx = 0; byteIdx < secretLen; byteIdx++) {
    let secretByte = 0;
    for (let i = 0; i < parsedShares.length; i++) {
      let li = 1;
      for (let j = 0; j < parsedShares.length; j++) {
        if (i === j) continue;
        const num = parsedShares[j].x;
        const denom = parsedShares[i].x ^ parsedShares[j].x;
        li = gfMul(li, gfDiv(num, denom));
      }
      secretByte = secretByte ^ gfMul(parsedShares[i].y[byteIdx], li);
    }
    secretBuffer[byteIdx] = secretByte;
  }

  return secretBuffer;
};

/**
 * Deterministic keyed HMAC-SHA-256 commitment of `data` under `factor`.
 *
 * Despite the historical name, this is NOT a blind-signature scheme (e.g. RSA blind
 * signatures): it provides no unblinding step and no signer-side protocol. It is only
 * suitable for keyed, one-way obfuscation of a value.
 */
export const blindData = (data: string | Buffer, factor: string): string => {
  return createHmac('sha256', factor).update(data).digest('hex');
};

/**
 * Generates a random token.
 */
export const generateToken = (length: number = 32, encoding: BufferEncoding = 'hex'): string => {
  return randomBytes(length).toString(encoding);
};

/**
 * HKDF key derivation using the standard HKDF-SHA-256 algorithm (RFC 5869).
 *
 * Derives a cryptographically strong sub-key from a master secret using
 * HKDF-SHA-256 (extract + expand). Safe to use for key diversification,
 * e.g. deriving encryption and MAC keys from a single master secret.
 *
 * @param secret - The input key material (IKM). A high-entropy master secret.
 * @param info   - Context/application-specific info string (e.g. 'session-key').
 *                 Different values produce independent, unrelated sub-keys.
 * @param length - Length of the derived key in bytes (default: 32).
 * @returns Hex-encoded derived key.
 */
export const deriveSubKey = (
  secret: string | Buffer,
  info: string,
  length: number = 32,
): string => {
  const ikm = Buffer.isBuffer(secret) ? secret : Buffer.from(secret);
  // hkdfSync(digest, ikm, salt, info, keylen) — empty salt uses a zero-filled buffer per RFC 5869 §2.2
  const derived = hkdfSync('sha256', ikm, Buffer.alloc(0), Buffer.from(info), length);
  return Buffer.from(derived).toString('hex');
};

/**
 * AES-256-GCM encrypted persistence.
 */
export const encryptSession = (obj: unknown, key: string | Buffer): string => {
  const iv = randomBytes(12);
  const keyBuffer = Buffer.isBuffer(key) ? key : Buffer.from(key, 'hex');
  const cipher = createCipheriv('aes-256-gcm', keyBuffer, iv);
  const content = JSON.stringify(obj);
  let encrypted = cipher.update(content, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  const authTag = cipher.getAuthTag().toString('hex');
  return `${iv.toString('hex')}:${authTag}:${encrypted}`;
};

/**
 * Decrypts AES-256-GCM.
 */
export const decryptSession = <T = unknown>(sessionStr: string, key: string | Buffer): T | null => {
  try {
    const parts = sessionStr.split(':');
    if (parts.length !== 3) return null;
    const [ivHex, authTagHex, encrypted] = parts;
    const keyBuffer = Buffer.isBuffer(key) ? key : decodeHexStrict(key, 32);
    const iv = decodeHexStrict(ivHex, 12);
    const authTag = decodeHexStrict(authTagHex, 16);
    const ctBuf = decodeHexStrict(encrypted);
    if (!keyBuffer || !iv || !authTag || !ctBuf) return null;
    const decipher = createDecipheriv('aes-256-gcm', keyBuffer, iv, { authTagLength: 16 });
    decipher.setAuthTag(authTag);
    let decrypted = decipher.update(ctBuf, undefined, 'utf8');
    decrypted += decipher.final('utf8');
    return safeJsonParse<T>(decrypted);
  } catch {
    return null;
  }
};

const WOTS_LEN = 67; // 64 message nibbles + 3 checksum nibbles

/**
 * Module-level registry of public key fingerprints that have already been used to sign.
 *
 * WOTS is a **one-time** signature scheme: signing with the same private key twice
 * leaks enough private key material to forge arbitrary signatures. This registry
 * enforces the one-time constraint at runtime by throwing on key reuse.
 *
 * Note: This registry is in-process only. For multi-process or persistent deployments,
 * enforce key-use tracking in a shared store (e.g. a database) and generate a fresh
 * key pair per message.
 */
const _usedWotsKeys = new Set<string>();

/**
 * Generates a Winternitz One-Time Signature (WOTS) key pair for post-quantum signing.
 *
 * @deprecated Scheduled for removal in v3.0.0. Textbook unrandomized WOTS is stateful and
 * non-standard; migrate to Node.js native ML-DSA (FIPS 204) or `@noble/post-quantum`.
 *
 * @returns An object with `publicKey` and `privateKey` as semicolon-delimited hex strings.
 */
export const generatePQCKeyPair = (): { publicKey: string; privateKey: string } => {
  const privKeyParts: string[] = [];
  const pubKeyParts: string[] = [];
  for (let i = 0; i < WOTS_LEN; i++) {
    const part = randomBytes(32).toString('hex');
    privKeyParts.push(part);

    let current = Buffer.from(part, 'hex');
    for (let j = 0; j < 15; j++) {
      current = createHash('sha256').update(current).digest();
    }
    pubKeyParts.push(current.toString('hex'));
  }
  return {
    publicKey: pubKeyParts.join(';'),
    privateKey: privKeyParts.join(';'),
  };
};

/**
 * Signs a message using a Winternitz One-Time Signature (WOTS) private key.
 *
 * @deprecated Scheduled for removal in v3.0.0. Migrate to ML-DSA (FIPS 204) or `@noble/post-quantum`.
 */
export const signPQC = (data: string | Buffer, privateKeyStr: string): string => {
  const msgHash = createHash('sha256').update(data).digest();
  const nibbles: number[] = [];
  let checksum = 0;
  for (let i = 0; i < 32; i++) {
    const byte = msgHash[i];
    const n1 = byte >> 4;
    const n2 = byte & 0x0f;
    nibbles.push(n1, n2);
    checksum += 15 - n1 + (15 - n2);
  }

  const c1 = (checksum >> 8) & 0x0f;
  const c2 = (checksum >> 4) & 0x0f;
  const c3 = checksum & 0x0f;
  nibbles.push(c1, c2, c3);

  const privParts = privateKeyStr.split(';');
  if (privParts.length !== WOTS_LEN) throw new Error('Invalid private key length.');

  const decodedParts: Buffer[] = [];
  for (const part of privParts) {
    const buf = decodeHexStrict(part, 32);
    if (!buf) throw new Error('Invalid private key encoding.');
    decodedParts.push(buf);
  }

  // Derive a canonical fingerprint from the decoded public-key chain end of part[0]
  // so case variations (toUpperCase) or trailing non-hex chars cannot bypass reuse detection.
  let pubPart0 = decodedParts[0];
  for (let j = 0; j < 15; j++) {
    pubPart0 = createHash('sha256').update(pubPart0).digest();
  }
  const keyFingerprint = pubPart0.toString('hex');
  if (_usedWotsKeys.has(keyFingerprint)) {
    throw new Error(
      'WOTS_KEY_REUSE: This WOTS private key has already been used to sign a message. ' +
        'Reusing a WOTS key leaks private key material and breaks the security of the scheme. ' +
        'Generate a new key pair with generatePQCKeyPair() for each message.',
    );
  }
  _usedWotsKeys.add(keyFingerprint);

  const sigParts: string[] = [];
  for (let i = 0; i < WOTS_LEN; i++) {
    const n = nibbles[i];
    let current = decodedParts[i];
    for (let j = 0; j < n; j++) {
      current = createHash('sha256').update(current).digest();
    }
    sigParts.push(current.toString('hex'));
  }
  return sigParts.join(';');
};

/**
 * Verifies a Winternitz One-Time Signature (WOTS) against a message and public key.
 *
 * @deprecated Scheduled for removal in v3.0.0. Migrate to ML-DSA (FIPS 204) or `@noble/post-quantum`.
 */
export const verifyPQCSignature = (
  data: Buffer | string,
  signature: string,
  publicKey: string,
): boolean => {
  try {
    const msgHash = createHash('sha256').update(data).digest();
    const nibbles: number[] = [];
    let checksum = 0;
    for (let i = 0; i < 32; i++) {
      const byte = msgHash[i];
      const n1 = byte >> 4;
      const n2 = byte & 0x0f;
      nibbles.push(n1, n2);
      checksum += 15 - n1 + (15 - n2);
    }

    const c1 = (checksum >> 8) & 0x0f;
    const c2 = (checksum >> 4) & 0x0f;
    const c3 = checksum & 0x0f;
    nibbles.push(c1, c2, c3);

    const sigParts = signature.split(';');
    const pubParts = publicKey.split(';');
    if (sigParts.length !== WOTS_LEN || pubParts.length !== WOTS_LEN) return false;

    for (let i = 0; i < WOTS_LEN; i++) {
      const n = nibbles[i];
      let current = decodeHexStrict(sigParts[i], 32);
      const expected = decodeHexStrict(pubParts[i], 32);
      if (!current || !expected) return false;
      for (let j = 0; j < 15 - n; j++) {
        current = createHash('sha256').update(current).digest();
      }
      if (!timingSafeEqual(current, expected)) return false;
    }
    return true;
  } catch {
    return false;
  }
};

/**
 * Password hashing using Node's `scrypt`.
 * For new applications requiring OWASP 2024–2026 cost parameters (`N=131072`) with
 * self-describing PHC format, prefer {@link hashPasswordPHC}.
 */
export const hashPassword = async (password: string, salt?: string, options?: ScryptOptions) => {
  const actualSalt = salt || generateToken(16);
  const derivedKey = options
    ? await scryptAsync(password, actualSalt, 64, options)
    : await scryptAsync(password, actualSalt, 64);
  return { hash: derivedKey.toString('hex'), salt: actualSalt };
};

/**
 * Verifies a password against a stored `hashPassword` hex digest and salt.
 */
export const verifyPassword = async (
  password: string,
  storedHash: string,
  salt: string,
  options?: ScryptOptions,
): Promise<boolean> => {
  if (!salt) return false;
  const storedBuffer = decodeHexStrict(storedHash, 64);
  if (!storedBuffer) return false;
  const { hash } = await hashPassword(password, salt, options);
  const hashBuffer = Buffer.from(hash, 'hex');
  return timingSafeEqual(hashBuffer, storedBuffer);
};

export interface ScryptPHCOptions {
  /** CPU/memory cost factor (power of 2). Defaults to OWASP-recommended `131072` (2^17). */
  N?: number;
  /** Block size parameter. Defaults to `8`. */
  r?: number;
  /** Parallelization parameter. Defaults to `1`. */
  p?: number;
  /** Key length in bytes. Defaults to `64`. */
  keyLength?: number;
}

/**
 * Hashes a password with OWASP-recommended `scrypt` parameters (`N=131072, r=8, p=1`)
 * and returns a self-describing PHC string: `$scrypt$ln=<log2N>,r=<r>,p=<p>$<saltHex>$<hashHex>`.
 */
export const hashPasswordPHC = async (
  password: string,
  options: ScryptPHCOptions = {},
): Promise<string> => {
  const N = options.N ?? 131072;
  const r = options.r ?? 8;
  const p = options.p ?? 1;
  const keyLength = options.keyLength ?? 64;
  const ln = Math.log2(N);
  if (!Number.isInteger(ln) || ln < 10 || ln > 22) {
    throw new RangeError('Mitigator: scrypt N must be a power of 2 between 2^10 and 2^22.');
  }
  const salt = randomBytes(16).toString('hex');
  const maxmem = Math.max(256 * 1024 * 1024, 256 * N * r);
  const derived = await scryptAsync(password, salt, keyLength, { N, r, p, maxmem });
  return `$scrypt$ln=${ln},r=${r},p=${p}$${salt}$${derived.toString('hex')}`;
};

/**
 * Verifies a password against a PHC-formatted `scrypt` hash produced by {@link hashPasswordPHC}.
 */
export const verifyPasswordPHC = async (password: string, phcHash: string): Promise<boolean> => {
  try {
    const parts = phcHash.split('$');
    if (parts.length !== 5 || parts[0] !== '' || parts[1] !== 'scrypt') return false;
    const params = Object.fromEntries(parts[2].split(',').map((kv) => kv.split('=')));
    const ln = Number.parseInt(params.ln ?? '', 10);
    const r = Number.parseInt(params.r ?? '', 10);
    const p = Number.parseInt(params.p ?? '', 10);
    if (!Number.isInteger(ln) || ln < 10 || ln > 22 || !Number.isInteger(r) || !Number.isInteger(p))
      return false;

    const salt = parts[3];
    const storedBuf = decodeHexStrict(parts[4]);
    if (!salt || !storedBuf || storedBuf.length < 16) return false;

    const N = 2 ** ln;
    const maxmem = Math.max(256 * 1024 * 1024, 256 * N * r);
    const derived = await scryptAsync(password, salt, storedBuf.length, { N, r, p, maxmem });
    return timingSafeEqual(derived, storedBuf);
  } catch {
    return false;
  }
};

/**
 * SHA-256.
 */
export const sha256 = (data: string): string => {
  return createHash('sha256').update(data).digest('hex');
};

type WorkerTask = (args: unknown[]) => Promise<unknown>;

const WORKER_TASKS: Record<string, WorkerTask> = Object.assign(
  Object.create(null) as Record<string, WorkerTask>,
  {
    hashPassword: async ([password, salt]: unknown[]) =>
      password === undefined ? undefined : hashPassword(password as string, salt as string),
    splitSecret: async ([secret, sharesCount, threshold]: unknown[]) =>
      splitSecret(secret as string | Buffer, sharesCount as number, threshold as number),
    reconstructSecret: async ([shares]: unknown[]) =>
      reconstructSecret(shares as string[]).toString('hex'),
  },
);

const runWorkerTask = async (
  port: { postMessage(msg: unknown): void },
  data: { functionName?: string; args?: unknown[] } | undefined,
): Promise<void> => {
  const { functionName = '', args = [] } = data || {};
  const task = Object.hasOwn(WORKER_TASKS, functionName) ? WORKER_TASKS[functionName] : undefined;
  if (!task) {
    port.postMessage({ status: 'error', error: `Unknown function: ${functionName}` });
    return;
  }
  try {
    const result = await task(args);
    port.postMessage(result === undefined ? { status: 'success' } : { status: 'success', result });
  } catch (err: unknown) {
    port.postMessage({ status: 'error', error: err instanceof Error ? err.message : String(err) });
  }
};

const startWorkerIfChild = async () => {
  try {
    const { isMainThread, parentPort, workerData } = await import('node:worker_threads');
    if (
      !isMainThread &&
      parentPort &&
      workerData &&
      typeof workerData === 'object' &&
      (workerData as Record<string, unknown>).__mitigator === MITIGATOR_WORKER_MARKER
    ) {
      await runWorkerTask(parentPort, workerData);
    }
  } catch {
    // node:worker_threads is not supported/needed in this environment, skip execution
  }
};

// Start worker if executed inside worker child thread (void expression to avoid unhandled promise while keeping CJS compatibility)
// NOSONAR: top-level await is unavailable in the CJS build output.
void startWorkerIfChild(); // NOSONAR

/**
 * Versioned keyring for AES-256-GCM session encryption and zero-downtime key rotation.
 */
export class Keyring {
  private readonly keyMap = new Map<string, Buffer>();

  constructor(
    public readonly currentVersion: string,
    keys: Record<string, string | Buffer>,
  ) {
    if (!currentVersion || currentVersion.includes(':')) {
      throw new Error('Keyring: currentVersion must be non-empty and cannot contain ":".');
    }
    for (const [ver, raw] of Object.entries(keys)) {
      if (!ver || ver.includes(':')) {
        throw new Error(`Keyring: version "${ver}" cannot be empty or contain ":".`);
      }
      const buf = Buffer.isBuffer(raw) ? raw : decodeHexStrict(raw, 32);
      if (buf?.length !== 32) {
        throw new Error(`Keyring: key for version "${ver}" must be exactly 32 bytes (256-bit).`);
      }
      this.keyMap.set(ver, buf);
    }
    if (!this.keyMap.has(currentVersion)) {
      throw new Error(`Keyring: currentVersion "${currentVersion}" not found in keys map.`);
    }
  }

  getKey(version: string): Buffer | undefined {
    return this.keyMap.get(version);
  }
}

export interface KeyringEncryptOptions {
  aad?: string | Buffer;
  ttlMs?: number;
}

/**
 * Encrypts a session payload using the current key in a `Keyring`,
 * optionally binding Additional Authenticated Data (AAD) and a TTL.
 */
export const encryptSessionWithKeyring = (
  obj: unknown,
  keyring: Keyring,
  options: KeyringEncryptOptions = {},
): string => {
  const keyBuffer = keyring.getKey(keyring.currentVersion)!;
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', keyBuffer, iv);
  if (options.aad !== undefined) {
    cipher.setAAD(Buffer.isBuffer(options.aad) ? options.aad : Buffer.from(options.aad, 'utf8'));
  }
  const envelope =
    options.ttlMs !== undefined ? { data: obj, exp: Date.now() + options.ttlMs } : { data: obj };
  let encrypted = cipher.update(JSON.stringify(envelope), 'utf8', 'hex');
  encrypted += cipher.final('hex');
  const authTag = cipher.getAuthTag().toString('hex');
  return `${keyring.currentVersion}:${iv.toString('hex')}:${authTag}:${encrypted}`;
};

const decryptEnvelopeWithKeyring = <T = unknown>(
  sessionStr: string,
  keyring: Keyring,
  aad?: string | Buffer,
): { data: T; exp?: number } | null => {
  try {
    const parts = sessionStr.split(':');
    if (parts.length !== 4) return null;
    const [version, ivHex, authTagHex, encrypted] = parts;
    const keyBuffer = keyring.getKey(version);
    const iv = decodeHexStrict(ivHex, 12);
    const authTag = decodeHexStrict(authTagHex, 16);
    const ctBuf = decodeHexStrict(encrypted);
    if (!keyBuffer || !iv || !authTag || !ctBuf) return null;

    const decipher = createDecipheriv('aes-256-gcm', keyBuffer, iv, { authTagLength: 16 });
    if (aad !== undefined) {
      decipher.setAAD(Buffer.isBuffer(aad) ? aad : Buffer.from(aad, 'utf8'));
    }
    decipher.setAuthTag(authTag);
    let decrypted = decipher.update(ctBuf, undefined, 'utf8');
    decrypted += decipher.final('utf8');
    const envelope = safeJsonParse<{ data: T; exp?: number }>(decrypted);
    if (envelope.exp !== undefined && Date.now() > envelope.exp) return null;
    return envelope;
  } catch {
    return null;
  }
};

/**
 * Decrypts a versioned session payload using the matching key from a `Keyring`.
 */
export const decryptSessionWithKeyring = <T = unknown>(
  sessionStr: string,
  keyring: Keyring,
  aad?: string | Buffer,
): T | null => {
  const envelope = decryptEnvelopeWithKeyring<T>(sessionStr, keyring, aad);
  return envelope ? envelope.data : null;
};

/**
 * Re-encrypts a session payload under the `Keyring`'s current key version,
 * preserving the original `exp` expiration timestamp unless `options.ttlMs` is provided.
 */
export const rotateSession = (
  sessionStr: string,
  keyring: Keyring,
  options: KeyringEncryptOptions = {},
): string | null => {
  const envelope = decryptEnvelopeWithKeyring(sessionStr, keyring, options.aad);
  if (!envelope) return null;
  const remainingTtlMs =
    options.ttlMs ??
    (envelope.exp !== undefined ? Math.max(0, envelope.exp - Date.now()) : undefined);
  return encryptSessionWithKeyring(envelope.data, keyring, {
    aad: options.aad,
    ttlMs: remainingTtlMs,
  });
};

/**
 * Generates an Ed25519 key pair (PEM SPKI/PKCS8) for fast modern signatures.
 */
export const generateEd25519KeyPair = (): { publicKey: string; privateKey: string } => {
  return generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
};

export const signEd25519 = (data: string | Buffer, privateKeyPem: string): string => {
  return cryptoSign(null, Buffer.isBuffer(data) ? data : Buffer.from(data), privateKeyPem).toString(
    'base64url',
  );
};

export const verifyEd25519 = (
  data: string | Buffer,
  signatureB64Url: string,
  publicKeyPem: string,
): boolean => {
  try {
    return cryptoVerify(
      null,
      Buffer.isBuffer(data) ? data : Buffer.from(data),
      publicKeyPem,
      Buffer.from(signatureB64Url, 'base64url'),
    );
  } catch {
    return false;
  }
};

/**
 * Generates an X25519 key pair (PEM SPKI/PKCS8) for Diffie-Hellman key agreement.
 */
export const generateX25519KeyPair = (): { publicKey: string; privateKey: string } => {
  return generateKeyPairSync('x25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
};

export const deriveSharedSecret = (privateKeyPem: string, peerPublicKeyPem: string): Buffer => {
  return diffieHellman({
    privateKey: createPrivateKey(privateKeyPem),
    publicKey: createPublicKey(peerPublicKeyPem),
  });
};
