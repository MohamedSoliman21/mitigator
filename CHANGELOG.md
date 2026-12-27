# Changelog

All notable changes to **Mitigator** will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

---

## [2.2.0] — 2026-12-27

### Added

- **Zero-Node Edge Runtime Entrypoint (`mitigator/edge`)**: Added dedicated Edge-compatible subpath export (`nextJsMiddleware`, `fetchMiddleware`, `headers`, `safeJson`, `safeMerge`) with zero `node:*` imports; migrated `headers.generateNonce()` to Web Crypto (`globalThis.crypto.getRandomValues`) and `safeJson.parse()` to `TextEncoder`.
- **NestJS DI Middleware Factory & Server Preset Options (`presets`)**: Added `createMitigatorMiddleware(options)` and configurable `store` (`RedisStore`) + `headers` overrides on `expressMiddleware`.
- **TOTP Base32 & Replay Counter (`auth`)**: Added `encoding?: 'utf8' | 'base32'` to `generateTOTP`/`verifyTOTP` and added `verifyTOTPWithDelta()` returning `{ valid, matchedCounter }` for RFC 6238 §5.2 replay protection.
- **Rate-Limiter Lifecycle & Bounds (`rate-limit`)**: Added `destroy()` to `RateLimiter` and `AdaptiveRateLimiter`, `maxKeys` caps to `MemoryStore` and `TokenBucket`, negative-token rejection in `TokenBucket`, and dedicated `${id}:killed` ban keys.

### Fixed

- **WebAuthn & Shamir & Keyring Hardening (`auth`, `crypto`)**: Hashed raw `clientDataJSON` bytes + added algorithm option and `!expectedOrigin` check in `verifyPasskeyAssertion`; bounds-checked `parseAuthenticatorData`; replaced GF(256) lookup tables with constant-time bit-wise field arithmetic, batched `randomBytes`, and strict share validation in Shamir SSS; backed `Keyring` with `Map` + 32-byte key & `:` validation; protected `WORKER_TASKS` with `Object.create(null)` + `Object.hasOwn`.
- **Headers, HTTP, Sanitize, Validate & FS Polish**: Added Reporting API v1 support to `parseCSPReport`, froze exported security constants, fixed `sanitizeMediaTags` `viewBox` + external `fill="url(...)"`, blocked embedded credentials & `\` in `isSafeUrl`, fixed `isSecure` `trustProxy` option, `analyzeDoSThreat` chunked POST false positive, `normalizeUrl` multi-slash collapsing, `isType([], 'object')`/`NaN`, `enforceSchema` `Object.hasOwn`, `maskPII` Bearer `+/=` + Luhn check, `checkPwnedPassword` `Add-Padding: true`, `resolveSafePath` `..config` false positive, and Express 4 async error forwarding + `res.headersSent` guard.
- **CI & Packaging**: Added `./edge` subpath export, bumped `engines.node` to `>=20.3.0`, added `permissions: { contents: read }` and Windows + Node 24 CI matrix, and added git-tag-to-`package.json` verification in `publish.yml`.

### Deprecated

- Marked `auth.verifyPasskeySignature` and static `NestJsMitigatorMiddleware.configure` as `@deprecated` for removal in `v3.0.0`.

---

## [2.1.0] — 2026-12-11

### Security

- **SSRF DNS Rebinding Fix (`http`)**: Refactored `safeFetch()` to pin socket connections to the exact IP address(es) validated by `createSafeDnsLookup()` (preserving TLS SNI) and expanded `isPrivateOrInternalIP()` with full RFC 6890 IPv4/IPv6 ranges (`192.88.99.0/24`, `::ffff:0:0:0/96`, Teredo `2001:0000::/32`, `2001:db8::/32`, `2001:2::/48`, `2001:10::/28`, `2001:20::/28`, `fec0::/10`).
- **Prototype Pollution Fix (`safe-merge`)**: Fixed `safeMerge.merge()` leaving nested `__proto__`/`constructor`/`prototype` keys intact when target keys were missing or non-object, fixed DAG shared-reference false positives, preserved built-in instances, made `deepFreeze` cycle-safe, and added `safe-merge.test.ts`.
- **CSRF, JWT & Strict Hex Validation (`auth`, `crypto`)**: Enforced strict hex decoding across `verifyCSRF`, `verifyHmacResponse`, `verifyWebhookSignature`, `verifyApiKey`, `verifyPassword`, `decryptSession`, and `decryptSessionWithKeyring`. Enforced 32-byte minimum CSRF tokens, rejected empty secrets, eliminated `sessionId!token` delimiter ambiguity, fixed JWT `exp: 0`/non-numeric/empty-secret/`HS1` bypasses, added RFC 7519 array `aud` support, and hardened webhook multi-`v1` + binary payload verification.
- **WOTS Reuse Guard Hardening (`crypto`)**: Enforced strict 32-byte hex decoding and canonical byte fingerprinting in `signPQC()` to close case-sensitivity reuse bypasses; marked custom WOTS `@deprecated` for removal in `v3.0.0`.
- **Session Rotation TTL Preservation (`crypto`)**: Fixed `rotateSession()` preserving original `exp` timestamps unless `options.ttlMs` overrides them.
- **Fastify Encapsulation & Fetch IP Spoofing (`presets`)**: Attached `Symbol.for('skip-override') = true` to `fastifyPlugin()`, defaulted `fetchMiddleware` `trustedProxyHops` to `0`, fixed `NestJsMitigatorMiddleware.configure({ rateLimit: false })`, and hardened `SecureLoggerChain` to hash redacted payloads with CRLF sanitization and optional HMAC key.
- **Filesystem Hardening (`fs`)**: Fixed `sanitizeFilename()` dot-space traversal (`'. .. .'`), stripped Windows ADS/illegal characters, hardened `safeRead()` to FD-based `O_NOFOLLOW` + streaming `maxBytes`, added offset-aware `MAGIC_SIGNATURES` (`MP4`, `WEBP`, `WAV`) + `bytesRead` verification, and hardened `validateArchiveEntries()` against `NaN`, symlinks, and total-size bombs.
- **DOM Clobbering, CSP Injection & DoS Protections (`sanitize`, `headers`, `safe-json`, `validate`, `utils`)**: Replaced `preventDOMClobbering()` regex with a tag-aware attribute scanner, added CSP/Permissions-Policy injection validation, added `maxBytes` + linear pre-parse depth scanning to `safeJson.parse()`, and added circular-reference protection to `scanForSecrets()`, `redact()`, `getDepth()`, and `containsPollution()`.
- **Distributed Rate Limiting & CJS Telemetry (`rate-limit`, `telemetry`)**: Added atomic Lua `eval` support and `node-redis` v4 result handling to `RedisStore`; anchored the telemetry provider on `globalThis[Symbol.for('mitigator.telemetry.provider.v1')]` with `try/catch` isolation.
- **CLI Scanner Fixes (`mitigator-audit`)**: Fixed `.env`/`.env.*` and `.json` secret scanning, switched to `lstatSync` to prevent symlink loops, and replaced regex comment stripping with a string-aware stripper.

### Added

- **OWASP-Strength Password Hashing (`crypto`)**: Added `hashPasswordPHC()` and `verifyPasswordPHC()` using OWASP `scrypt` defaults (`N=131072, r=8, p=1`) in self-describing PHC format.
- **Quality Gates**: Added `vitest.config.ts` and `tsconfig.test.json` to typecheck all test suites.

---

## [2.0.1] — 2026-12-01

### Security

- **AES-GCM Tag Truncation (`crypto`)**: Enforced 16-byte authentication tag and 12-byte IV lengths (`authTagLength: 16`) in `decryptSession` and `decryptSessionWithKeyring`.
- **Worker Thread Isolation (`crypto`)**: Guarded `startWorkerIfChild` with `MITIGATOR_WORKER_MARKER` so user worker threads importing `mitigator` are never hijacked.
- **Open Redirect & URL Bypass (`http`, `sanitize`)**: Hardened `isSafeRedirect` and `isSafeUrl` against backslash (`/\evil.com`), control-character, embedded-credential, and non-HTTP scheme bypasses.
- **SSRF & `safeFetch` Hardening (`http`)**: Added DNS resolution via `createSafeDnsLookup()` in `safeFetch`, streaming `maxBytes` enforcement for chunked responses, full-lifecycle timeouts, trailing-dot normalization (`localhost.`), and IPv4-in-IPv6 (`::127.0.0.1`, NAT64 `64:ff9b::/96`, 6to4 `2002::/16`) plus RFC 2544 / TEST-NET range blocking in `isPrivateOrInternalIP`.
- **SVG/MathML XSS (`sanitize`)**: Replaced regex-based `sanitizeMediaTags` with `sanitize-html` using an explicit SVG/MathML allowlist that strips unclosed `<script>` tags and `on*` event handlers.
- **Passkey / WebAuthn Verification (`auth`)**: Required `expectedOrigin` and rejected `crossOrigin: true` in `verifyPasskeyRegistration`; added `authData` length check, User Presence (`UP`), optional User Verification (`UV`), and optional `rpIdHash` verification to `verifyPasskeyAssertion`.
- **CSRF Session Binding (`auth`)**: Added optional `sessionId` binding to `generateCSRF` and `verifyCSRF` (OWASP Signed Double-Submit Cookie pattern).
- **Symlink & Size Protection (`fs`)**: Updated `safeRead` to resolve canonical paths via `resolveSafeRealPath` and added an optional `maxBytes` limit.
- **Rate-Limit IP Spoofing (`presets`)**: Added `getClientIp` and `trustedProxyHops` options to `fetchMiddleware` and changed default `X-Forwarded-For` extraction to read from the right-hand side.

---

## [2.0.0] — 2026-11-18

> [!WARNING]
> This release contains breaking changes. See **Removed** and **Changed** below.

### Added

- **SSRF Protection (`http`)**: Added `isPrivateOrInternalIP`, `validateSafeOutboundUrl`, `createSafeDnsLookup` (DNS rebinding defense), and `safeFetch` (timeout, redirect-blocking, and response size cap).
- **CORS & Headers (`headers`)**: Added `crossOriginIsolationHeaders` (COOP/COEP/CORP), `buildPermissionsPolicy`, and `createCorsGuard` (strict origin allowlist with credential/wildcard safety check).
- **Auth & Token Lifecycle (`auth`)**: Added `generateTOTP`, `verifyTOTP`, `generateBackupCodes`, `signJwt`, `verifyAndDecodeJwt`, `signWebhookPayload`, `verifyWebhookSignature`, `generateApiKey`, `hashApiKey`, and `verifyApiKey`.
- **Crypto & Key Rotation (`crypto`)**: Added `Keyring`, `encryptSessionWithKeyring`, `decryptSessionWithKeyring`, `rotateSession` (with AAD & TTL support), and Ed25519/X25519 helpers (`generateEd25519KeyPair`, `signEd25519`, `verifyEd25519`, `generateX25519KeyPair`, `deriveSharedSecret`).
- **File Hardening (`fs`)**: Expanded `MAGIC_NUMBERS` (`WEBP`, `ZIP`, `WASM`, `MP4`, `WAV`), added `sanitizeFilename`, and `validateArchiveEntries` (Zip-Slip & decompression bomb guard).
- **AI/LLM Security & PII (`validate`, `sanitize`)**: Added `hasPromptInjectionPattern`, `maskPII`, and `sanitizeUnicode` (NFKC + zero-width/bidi stripping).
- **Presets & CLI (`presets`, `mitigator-audit`)**: Added universal `fetchMiddleware` for Fetch-standard runtimes and `--format json|sarif` output in `mitigator-audit`.

### Removed (Breaking)

- **`http.generateTLSFingerprint`**: Removed `@deprecated` alias; use `http.generateHeaderFingerprint`.
- **`utils.encryptFPE`**: Removed `@deprecated` alias; use `utils.deterministicDigitTransform`.

### Changed (Breaking)

- **`headers.standardHeaders`**: Enabled `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Embedder-Policy: require-corp`, and `Cross-Origin-Resource-Policy: same-origin` by default.

---

## [1.1.0] — 2026-11-09

### Added

- **Subpath exports (`package.json` & `tsup.config.ts`)**: Added explicit ESM, CJS, and `.d.ts` subpath exports for all modules (`mitigator/auth`, `mitigator/crypto`, `mitigator/fs`, `mitigator/headers`, `mitigator/http`, `mitigator/rate-limit`, `mitigator/safe-json`, `mitigator/safe-merge`, `mitigator/sanitize`, `mitigator/utils`, `mitigator/presets`, `mitigator/telemetry`, `mitigator/validate`) to support tree-shaking and Edge runtime imports without pulling in Node-only modules.
- **`fs.resolveSafeRealPath`**: Added async canonical symlink resolution via `fs.realpath` to prevent symlink escape / local file inclusion (LFI) attacks.
- **`auth.generateCSRF` / `auth.verifyCSRF` HMAC signing**: Added optional `secret` parameter for HMAC-SHA256 Signed Double-Submit Cookie CSRF tokens.
- **`sanitize.SAFE_CSS_STYLES`**: Added default CSS property allowlist to `sanitizeHtml` to block CSS expressions, external `url()` exfiltration, and `position: fixed` UI redressing.
- **`http.generateHeaderFingerprint`**: Added accurately named HTTP header fingerprinting function (keeping `generateTLSFingerprint` as a `@deprecated` alias).

### Fixed

- **`auth.generateCSRF`**: Fixed bug where `generateCSRF()` returned two distinct random tokens for `token` and `cookieValue`, causing `verifyCSRF(token, cookieValue)` to always fail in stateless Double-Submit Cookie mode.
- **`sanitize.stripTags`**: Replaced naive `/<[^>]*>?/gm` regex with `sanitize-html`'s HTML5 parser (`allowedTags: []`) to prevent nested tag reconstruction (`<<script>script>`) and attribute `>` bypasses.
- **`utils.enforceSafeQuery`**: Extended unparameterized SQL injection detection beyond `WHERE` to also inspect `HAVING`, `VALUES`, and `SET` clauses as well as `/*` block comments.
- **`mitigator-audit` CLI**: Stripped JS/TS comments before heuristic scanning to reduce false positives on commented-out code, and allowed destructured `expressMiddleware` imports.

### Security

- **Dependencies**: Updated `vitest` and `@vitest/coverage-v8` to `^5.1.0`, `typescript-eslint` to `^8.72.1`, `sanitize-html`'s `deepmerge` tree, and enforced `minimatch` (`^11.0.5`) and `esbuild` (`^0.28.2`) overrides to resolve all 14 `npm audit` advisories (`0 vulnerabilities`).

### Docs

- **CONTRIBUTING**: corrected the stated Node.js minimum (`>=20.0.0`) and replaced the stale "ZKP"
  reference with "HMAC challenge-response".

---

## [1.0.6] — 2026-10-06

### Fixed

- **`isJwtValid` ES256/ES384/ES512**: ECDSA JWT signatures are raw `R||S` (RFC 7518 §3.4), but
  were verified using Node's default DER encoding, so valid tokens from standard JWT libraries
  were rejected. `ES*` algorithms are now verified with `dsaEncoding: 'ieee-p1363'`.
  > ⚠️ DER-encoded ECDSA signatures (which are not valid JWTs) are no longer accepted.
- **`redact` case sensitivity**: the lowercased input key was compared against the raw
  `SENSITIVE_KEYS` set, so the default `apiKey` entry never matched and API keys were not
  redacted. Both sides are now compared case-insensitively, including custom `redactKeys`.

### Security

- **Dependencies**: bumped `sanitize-html` to `^2.18.0` (removes vulnerable `source-map-js` from
  the production tree) and ran `npm audit fix` for the dev-only `brace-expansion` advisory.
  `npm audit --audit-level=high` passes again, unblocking the CI audit step.

### Docs

- **`crypto`**: corrected the Shamir GF(256) polynomial description — `0x11d` (Reed–Solomon),
  not the AES polynomial `0x11b`.
- **`blindData`**: clarified in JSDoc that it is a keyed HMAC, not a blind-signature scheme.
- **CHANGELOG**: restored the missing `[1.0.2]` and `[1.0.3]` sections and fixed the
  `[1.0.4]` compare link.

---

## [1.0.5] — 2026-09-25

### Fixed

- **`encryptFPE` missing deprecated re-export**: CHANGELOG v1.0.1 promised `encryptFPE` would be
  kept as a `@deprecated` backward-compat alias for `deterministicDigitTransform`, but it was
  never added. Any caller using the old name received a runtime crash. The alias is now exported
  from `utils`.
- **`buildStrictCSP` double-nonce**: `buildStrictCSP` hardcoded `'nonce-${nonce}'` in the
  `script-src` sources array _and_ passed `nonce` as a second argument to `buildCSP`, which
  appended the nonce a second time. The redundant argument has been removed; the nonce now
  appears exactly once in the emitted CSP string.
- **`standardHeaders` HSTS missing `preload`**: The `Strict-Transport-Security` value in
  `standardHeaders` (used by all middleware presets) was missing `; preload`, inconsistent
  with the `strictTransportSecurity` preset in `utils.standardSecurityPreset`.
- **Orphaned JSDoc in `validate/index.ts`**: A duplicate, dangling JSDoc block above
  `HIBP_API_ORIGIN` (not attached to any declaration) has been removed.
- **Typo in `http/index.ts` JSDoc**: `Analyzestraffic` corrected to `Analyzes traffic`.

### Changed

- **Strict Typing Enforcement**:
  - Enforced `@typescript-eslint/no-explicit-any` as an error in `eslint.config.js`.
  - Exported standard ESLint Flat Config array directly in `eslint.config.js`.
  - Added strict `npm run typecheck` step to `build` script in `package.json`.
  - Added strict `typecheck` step to GitHub Actions CI (`test.yml` and `publish.yml`) to fail on any `any` type usage or type checking errors.

### Docs

- **README**: Replaced misleading "ZKP challenges" claim with "HMAC challenge-response".
- **README**: Added `telemetry` module to the Modules Overview table.
- **CHANGELOG**: Corrected stated Node.js minimum version from `>=18.0.0` to `>=20.0.0`.
- **CHANGELOG**: Fixed broken version link footer — added missing `[1.0.4]` link, removed
  stale `[1.0.2]` reference that had no corresponding changelog section.

---

## [1.0.4] — 2026-09-08

### Refactor & Type Safety

- **Zero `any` Types**:
  - Eliminated all `@typescript-eslint/no-explicit-any` warnings across `src/` (achieved 0 ESLint warnings, 0 errors).
  - Defined minimal structural framework interfaces (`ExpressRequestLike`, `ExpressResponseLike`, `ExpressNextFunction`, `NextJsResponseLike`, `FastifyRequestLike`, `FastifyReplyLike`, `FastifyInstanceLike`, `BaseLoggerLike`, `HttpRequestLike`).
  - Strengthened generic typing and `unknown` bounds for `safeJson.parse<T = unknown>`, `safeMerge.merge<T, S>`, `safeMerge.sanitizeObject<T>`, `validate.scanForSecrets`, `validate.isType`, and `validate.enforceSchema<T>`.
  - Replaced all untyped `catch (err: any)` exception clauses with safe `catch (err: unknown)` handlers and `instanceof Error` message normalizers.
  - Strongly typed test mocks across Vitest test suites without loose `as any` casts.

### Quality & Static Analysis

- **`rate-limit.test.ts`**:
  - Added assertion verification for `MemoryStore` garbage collection unref test.
  - Strongly typed mock Redis client to conform to `RedisClientLike` interface.
- **`crypto`**:
  - Refactored message status check to optional chaining (`msg?.status`).
  - Converted worker child bootstrap initialization to top-level `await`.
- **SonarQube Refactoring**:
  - Converted duplicate test suites in `src/safe-json/safe-json.test.ts` and `src/sanitize/sanitize.test.ts` into parameterized `it.each` suites.
  - Used `.toHaveLength(16)` assertion in `src/headers/headers.test.ts` for improved diagnostic reporting.

---

## [1.0.3] — 2026-09-07

### Security & Hardening

- **`checkPwnedPassword`**:
  - Hardened against Server-Side Request Forgery (CWE-918) with strict 5-character hexadecimal regex validation (`HIBP_PREFIX_REGEX = /^[0-9A-F]{5}$/`) and locked origin check (`api.pwnedpasswords.com`).
  - Added a 5,000ms request timeout with connection abort (`req.destroy()`) to prevent resource exhaustion and hanging socket leaks (CWE-400).
  - Explicitly validates HTTP status `200 OK` and drains unread response streams (`res.resume()`) on unexpected statuses before early termination.
  - Sanitized error handling in `catch` blocks to prevent sensitive stack trace or internal diagnostic exposure in logs (CWE-209 / CWE-532).
- **`resolveSafePath`**:
  - Added explicit rejection of null-byte characters (`\0`) to prevent null-byte injection and path canonicalization bypasses (CWE-22 / CWE-23).

---

## [1.0.2] — 2026-09-06

### Fixed

- **`basicAuth`** now validates that the username does not contain a colon (`:`), throwing a `TypeError` per RFC 7617 §2.
- **`hasInjectionPattern`** now enforces an input length cap (8192 characters) and bounded regex quantifiers to prevent ReDoS attacks from oversized or crafted inputs.
- **`parseAuthenticatorData`** now parses the extension data present flag (bit 7) and returns `extensionsPresent` in `AuthenticatorDataResult`.

---

## [1.0.1] — 2026-09-02

### Fixed

- **`isJwtValid`** now validates the `nbf` (not-before) claim and rejects tokens with
  future `iat` (issued-at) timestamps exceeding a 60-second clock skew tolerance.
- **`TokenBucket`** fixed an issue where initial bucket consumption logic was
  redundant and could handle new bucket creation inconsistently.
- **`parseAuthenticatorData`** now exports an explicit TypeScript return interface
  `AuthenticatorDataResult` for complete type safety.
- **`verifyPasskeyRegistration`** now correctly handles browser-format (base64url-encoded)
  `clientDataJSON` in addition to raw JSON strings. Challenge bytes are compared using
  `timingSafeEqual` per WebAuthn Level 2 spec §7.1, preventing timing attacks and encoding
  mismatch false negatives.
- **`runIsolatedCrypto`** is now protected by a module-level `BoundedWorkerSemaphore` that
  caps concurrent Worker Thread spawning at `max(2, cpus - 1)`. Previously, a concurrency
  burst could spawn unbounded OS threads (DoS risk).

### Changed

- **`checkPwnedPassword`** now returns a `CheckPwnedResult` object `{ count, apiAvailable }`
  instead of a bare `number`. Callers can now distinguish "password is clean" (`apiAvailable: true,
count: 0`) from "HIBP API was unreachable" (`apiAvailable: false`).
  > ⚠️ **Breaking change** for callers reading the return value as a number directly.
  > Update: `const count = await checkPwnedPassword(p)` → `const { count } = await checkPwnedPassword(p)`.
- **`encryptFPE`** renamed to `deterministicDigitTransform` with a JSDoc correction making
  clear this is NOT NIST SP 800-38G (FF1/FF3-1) FPE. The old name is kept as a `@deprecated`
  re-export for backward compatibility.
- **`RedisStore`** constructor parameter `redisClient` typed from `any` to the new exported
  `RedisClientLike` interface, which describes the minimal Redis API surface used internally.

### Added

- `SECURITY.md` — vulnerability disclosure policy, response timeline, scope, CVSS severity
  classification, and safe harbor statement.
- `CHANGELOG.md` — this file.
- `engines` field in `package.json` declaring `>=20.0.0` as the minimum supported Node.js version.
- `npm audit --audit-level=high` step added to the GitHub Actions CI pipeline.
- `keywords` array in `package.json` for npm discoverability.
- `CheckPwnedResult` interface exported from `validate` module.
- `RedisClientLike` interface exported from `rate-limit` module.

---

## [1.0.0] — 2026-05-17

### Added

- Initial release.
- `sanitize` — HTML escaping, tag stripping, DOM Clobbering prevention via `sanitize-html`.
- `validate` — Schema enforcement, HIBP pwned password check (k-Anonymity), secret scanning,
  injection pattern detection (SQL, NoSQL, command).
- `headers` — Standard security headers, CSP builder with nonce support, strict CSP helper,
  CSP violation report parser.
- `auth` — WebAuthn/Passkey challenge generation and registration verification, FIDO2
  authenticatorData binary parser, JWT validation (HS256/RS256/ES256), CSRF, ZKP,
  honey tokens, RBAC helpers.
- `crypto` — AES-256-GCM session encryption, Shamir's Secret Sharing over GF(256),
  WOTS post-quantum key pair generation/signing/verification, scrypt password hashing,
  Worker Thread isolation for CPU-intensive operations, HKDF-like key derivation.
- `fs` — Root-locked path resolution (path traversal prevention), magic number file
  type verification.
- `http` — URL normalization, TLS fingerprinting, SRI hash generation.
- `rateLimit` — `MemoryStore` (with GC and `.unref()`), `RedisStore` (pipelining),
  `TokenBucket`, `AdaptiveRateLimiter` (security scoring, burst tracking, IP checker
  hooks, global kill-switch).
- `safeJson` — DoS-resistant JSON parsing (max depth/size), prototype pollution defense.
- `safeMerge` — Deep object merge protected against prototype pollution.
- `utils` — Sensitive data redaction, `SecureError`, prototype lockdown, buffer wiping,
  self-healing config monitor, environment security check, mTLS helpers.
- `presets` — Express, Fastify, NestJS, and Next.js Edge middleware presets with rate
  limiting, security headers, and cryptographically-chained secure logger.
- `mitigator-audit` CLI — Recursive directory scanner for hardcoded secrets, path
  traversal risks, prototype pollution patterns, and missing security headers.
- 200 unit tests across all modules. 100% line coverage.
- GitHub Actions CI with Node.js 18/20/22 matrix, lint, format check, build, and coverage.

[Unreleased]: https://github.com/MohamedSoliman21/mitigator/compare/v2.2.0...HEAD
[2.2.0]: https://github.com/MohamedSoliman21/mitigator/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/MohamedSoliman21/mitigator/compare/v2.0.1...v2.1.0
[2.0.1]: https://github.com/MohamedSoliman21/mitigator/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/MohamedSoliman21/mitigator/compare/v1.1.0...v2.0.0
[1.1.0]: https://github.com/MohamedSoliman21/mitigator/compare/v1.0.6...v1.1.0
[1.0.6]: https://github.com/MohamedSoliman21/mitigator/compare/v1.0.5...v1.0.6
[1.0.5]: https://github.com/MohamedSoliman21/mitigator/compare/v1.0.4...v1.0.5
[1.0.4]: https://github.com/MohamedSoliman21/mitigator/compare/v1.0.3...v1.0.4
[1.0.3]: https://github.com/MohamedSoliman21/mitigator/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/MohamedSoliman21/mitigator/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/MohamedSoliman21/mitigator/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/MohamedSoliman21/mitigator/releases/tag/v1.0.0
