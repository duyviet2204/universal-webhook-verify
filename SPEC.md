# SPEC.md — `universal-webhook-verify` (v0.1.0)

## 1. Architecture & Directory Structure

```text
universal-webhook-verify/
├── AGENTS.md
├── SPEC.md
├── LICENSE                       # MIT License
├── README.md                     # Quickstart, provider table, contributor CTA
├── CONTRIBUTING.md               # 4-step guide to add a new provider adapter
├── package.json                  # ESM + CJS dual build, exports map, zero dependencies
├── tsconfig.json
├── tsup.config.ts
├── vitest.config.ts
├── .github/
│   ├── workflows/
│   │   └── ci.yml                # Node 20 & 22 matrix: typecheck, test, build
│   ├── ISSUE_TEMPLATE/
│   │   └── new-provider.yml      # Template for requesting/claiming a provider adapter
│   └── PULL_REQUEST_TEMPLATE.md
├── src/
│   ├── index.ts                  # Main exports: verifyWebhook, registerProvider, types, adapters
│   ├── core/
│   │   ├── types.ts              # Shared TypeScript interfaces & error reason codes
│   │   ├── headers.ts            # Case-insensitive header reader (Web Headers & plain objects)
│   │   ├── encoding.ts           # Raw body -> Uint8Array, hex <-> bytes, base64 <-> bytes
│   │   ├── crypto.ts             # Web Crypto HMAC (SHA-256/1/512), Ed25519, timingSafeEqual
│   │   └── timestamp.ts          # Replay-attack tolerance validation (default: 300s)
│   └── providers/
│       ├── index.ts              # Built-in provider registry
│       ├── stripe.ts
│       ├── github.ts
│       ├── slack.ts
│       ├── shopify.ts
│       └── discord.ts
└── tests/
    ├── core/
    │   ├── crypto.test.ts
    │   ├── headers.test.ts
    │   └── timestamp.test.ts
    └── providers/
        ├── stripe.test.ts
        ├── github.test.ts
        ├── slack.test.ts
        ├── shopify.test.ts
        └── discord.test.ts
```

## 2. Public API Design

### Types (`src/core/types.ts`)
```ts
export type RawPayload = string | Uint8Array | ArrayBuffer;

export type HeaderInput =
  | Headers
  | Record<string, string | string[] | undefined>;

export type VerifyFailureReason =
  | "UNKNOWN_PROVIDER"
  | "MISSING_HEADER"
  | "INVALID_HEADER_FORMAT"
  | "EXPIRED_TIMESTAMP"
  | "FUTURE_TIMESTAMP"
  | "INVALID_SIGNATURE"
  | "INVALID_SECRET";

export interface VerifyOptions {
  payload: RawPayload;
  headers: HeaderInput;
  secret: string;
  /** Max allowed age/drift in seconds for timestamped providers. Default: 300. Set 0 to disable. */
  toleranceSeconds?: number;
  /** Optional current Unix timestamp in seconds (for deterministic testing). */
  now?: number;
}

export type VerifyResult =
  | {
      ok: true;
      provider: string;
      timestamp?: number;
    }
  | {
      ok: false;
      provider: string;
      reason: VerifyFailureReason;
      message: string;
    };

export interface ProviderAdapter {
  readonly name: string;
  verify(options: VerifyOptions): Promise<VerifyResult>;
}
```

### Main Entry (`src/index.ts`)
- `verifyWebhook(provider: BuiltInProvider | string, options: VerifyOptions): Promise<VerifyResult>`
- `registerProvider(adapter: ProviderAdapter): void` (allows users to plug in custom providers at runtime)
- Named provider exports for tree-shaking: `stripeProvider`, `githubProvider`, `slackProvider`, `shopifyProvider`, `discordProvider`.

## 3. Core Module Specifications

### `src/core/encoding.ts`
- `toBytes(payload: RawPayload): Uint8Array`
- `bytesToHex(bytes: Uint8Array): string` (lowercase)
- `hexToBytes(hex: string): Uint8Array | null` (return `null` on invalid length/chars, never throw)
- `bytesToBase64(bytes: Uint8Array): string` (runtime-agnostic using `btoa` without `Buffer` dependency)
- `base64ToBytes(base64: string): Uint8Array | null` (return `null` on invalid input)

### `src/core/crypto.ts`
- `timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean`:
  - Constant-time bitwise XOR comparison. If lengths differ, still return `false` safely without leaking content.
- `hmacSign(algorithm: "SHA-256" | "SHA-1" | "SHA-512", secret: string | Uint8Array, data: Uint8Array): Promise<Uint8Array>`
- `verifyHmacHex(algorithm, secret, data, expectedHex): Promise<boolean>`
- `verifyHmacBase64(algorithm, secret, data, expectedBase64): Promise<boolean>`
- `verifyEd25519(publicKeyHex: string, data: Uint8Array, signatureHex: string): Promise<boolean>`:
  - Uses `globalThis.crypto.subtle.importKey("raw", pubKeyBytes, { name: "Ed25519" }, false, ["verify"])` and `crypto.subtle.verify("Ed25519", ...)`.
  - Gracefully returns `false` on malformed key/signature lengths (must be 32-byte key and 64-byte signature).

### `src/core/headers.ts`
- `getHeader(headers: HeaderInput, name: string): string | undefined`:
  - Case-insensitive lookup.
  - If value is `string[]`, return the first element.

### `src/core/timestamp.ts`
- `validateTimestamp(timestampSec: number, toleranceSeconds?: number, nowSec?: number)`:
  - Default `toleranceSeconds = 300`. If `toleranceSeconds === 0`, skip check.
  - Reject non-finite or non-integer timestamps.
  - If `now - timestampSec > toleranceSeconds` -> `EXPIRED_TIMESTAMP`.
  - If `timestampSec - now > toleranceSeconds` -> `FUTURE_TIMESTAMP`.

## 4. Built-in Providers (v0.1.0)

1. **Stripe (`stripe`)**
   - Header: `stripe-signature` formatted as `t=<unix_sec>,v1=<hex>,v1=<hex_rotated>...`
   - Parse `t` and ALL `v1` values (must support multiple `v1` signatures for secret rotation).
   - Validate timestamp `t` against `toleranceSeconds`.
   - Signed data: `${t}.${payloadString}` (or byte concatenation of `${t}.` + raw payload bytes).
   - Algorithm: HMAC-SHA256 (hex). Succeeds if ANY `v1` matches via `timingSafeEqual`.

2. **GitHub (`github`)**
   - Header: `x-hub-signature-256` formatted as `sha256=<hex>`.
   - Signed data: raw payload bytes.
   - Algorithm: HMAC-SHA256 (hex).

3. **Slack (`slack`)**
   - Headers: `x-slack-signature` (`v0=<hex>`) and `x-slack-request-timestamp` (unix seconds).
   - Validate timestamp against `toleranceSeconds`.
   - Signed data: `v0:${timestamp}:` + raw payload bytes. - Algorithm: HMAC-SHA256 (hex).  4. **Shopify (`shopify`)** - Header: `x-shopify-hmac-sha256` (base64). - Signed data: raw payload bytes. - Algorithm: HMAC-SHA256 (base64).  5. **Discord (`discord`)** - Headers: `x-signature-ed25519` (hex, 64 bytes) and `x-signature-timestamp` (unix seconds string). - `secret` is the Discord application's hex-encoded Ed25519 public key (32 bytes). - Validate timestamp against `toleranceSeconds`. - Signed data: `${timestamp}` + raw payload bytes.
   - Algorithm: Ed25519.

## 5. Build, Tooling & Quality Gates
- Dev dependencies only: `typescript`, `tsup`, `vitest`, `@types/node`.
- `package.json` scripts:
  - `build`: `tsup` (outputs ESM `.mjs`, CJS `.cjs`, and `.d.ts` in `dist/`)
  - `test`: `vitest run`
  - `typecheck`: `tsc --noEmit`
  - `check`: `npm run typecheck && npm run test && npm run build`
- Minimum test coverage per provider:
  - Valid signature (string payload + Uint8Array payload)
  - Invalid/tampered payload or wrong secret
  - Missing header / malformed header
  - Expired timestamp & future timestamp (for timestamped providers)
  - Multiple `v1` signatures / key rotation (for Stripe)
  - Case-insensitive headers (`Headers` instance and plain object)

## 6. Open-Source Readiness Files
- `LICENSE`: MIT License (year 2026).
- `README.md`: Clear value proposition, zero-dep & runtime support badges/table, 5-line quickstart, Express & Cloudflare Workers examples, Supported Providers table, "Want to add a provider? Takes 15 minutes" link to `CONTRIBUTING.md`.
- `CONTRIBUTING.md`: Exact step-by-step instructions to add a provider adapter (copy template -> implement -> add tests -> run `npm run check` -> open PR).
- `.github/workflows/ci.yml`: Runs `npm ci` and `npm run check` on push and pull_request across Node 20 and 22.
- `.github/ISSUE_TEMPLATE/new-provider.yml`: Structured form asking for Provider Name, Official Webhook Docs URL, Signature Algorithm, Header Name(s), and Replay Protection details.
- `.github/PULL_REQUEST_TEMPLATE.md`: Checklist confirming zero dependencies, official docs link, raw payload verification, and passing tests.