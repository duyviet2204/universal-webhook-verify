# Contributing to `universal-webhook-verify`

Thanks for contributing! Adding a new webhook provider adapter takes about 15 minutes and follows a strict, modular pattern so the library stays zero-dependency, secure, and cross-runtime.

## Ground Rules

Before opening a PR, please keep these hard constraints in mind:

1. **Zero runtime dependencies** — `dependencies` in `package.json` must remain `{}`. Never import `node:crypto`, `Buffer`, or any Node-only module inside `src/`. Use only standard Web APIs and helpers in `src/core/`.
2. **Raw payload verification** — Always verify against raw bytes (`toBytes(options.payload)`). Never parse JSON before verifying.
3. **Constant-time signature checks** — Always use `verifyHmacHex`, `verifyHmacBase64`, `verifyEd25519`, or `timingSafeEqual` from `src/core/crypto.ts`. Never compare digests with `===`.
4. **Never throw on invalid webhooks** — Return a structured `{ ok: false, provider, reason, message }` `VerifyResult`.
5. **Deterministic tests** — Pass an explicit `now` timestamp in tests for timestamped providers so tests never flake on wall-clock time.
6. **Strict TypeScript** — Code must pass with `"strict": true`, `"noUncheckedIndexedAccess": true`, `"exactOptionalPropertyTypes": true`, and zero `any` types.

## Adding a Provider Adapter in 4 Steps

### Step 1: Create `src/providers/<name>.ts`

Copy this minimal template (keep adapters concise, around 30–70 lines):

```ts
import { verifyHmacHex } from "../core/crypto.js";
import { concatBytes, toBytes } from "../core/encoding.js";
import { getHeader } from "../core/headers.js";
import { parseTimestamp, validateTimestamp } from "../core/timestamp.js";
import type { ProviderAdapter, VerifyOptions, VerifyResult } from "../core/types.js";

const PROVIDER = "example";
const SIGNATURE_HEADER = "x-example-signature";
const TIMESTAMP_HEADER = "x-example-timestamp";

/**
 * Example webhook signature verifier (`x-example-signature`, HMAC-SHA256 hex).
 */
export const exampleProvider: ProviderAdapter = {
  name: PROVIDER,

  async verify(options: VerifyOptions): Promise<VerifyResult> {
    if (options.secret.length === 0) {
      return {
        ok: false,
        provider: PROVIDER,
        reason: "INVALID_SECRET",
        message: "Example webhook secret must not be empty.",
      };
    }

    const signatureHeader = getHeader(options.headers, SIGNATURE_HEADER);
    if (!signatureHeader) {
      return {
        ok: false,
        provider: PROVIDER,
        reason: "MISSING_HEADER",
        message: `Missing "${SIGNATURE_HEADER}" header.`,
      };
    }

    const timestampHeader = getHeader(options.headers, TIMESTAMP_HEADER);
    if (!timestampHeader) {
      return {
        ok: false,
        provider: PROVIDER,
        reason: "MISSING_HEADER",
        message: `Missing "${TIMESTAMP_HEADER}" header.`,
      };
    }

    const timestamp = parseTimestamp(timestampHeader);
    if (timestamp === null) {
      return {
        ok: false,
        provider: PROVIDER,
        reason: "INVALID_HEADER_FORMAT",
        message: `Header "${TIMESTAMP_HEADER}" must be a Unix timestamp in seconds.`,
      };
    }

    const tsResult = validateTimestamp(
      timestamp,
      options.toleranceSeconds,
      options.now,
    );
    if (!tsResult.ok) {
      return {
        ok: false,
        provider: PROVIDER,
        reason: tsResult.reason,
        message: tsResult.message,
      };
    }

    const signedPayload = concatBytes(
      toBytes(`${timestampHeader}.`),
      toBytes(options.payload),
    );
    const valid = await verifyHmacHex(
      "SHA-256",
      options.secret,
      signedPayload,
      signatureHeader,
    );

    if (!valid) {
      return {
        ok: false,
        provider: PROVIDER,
        reason: "INVALID_SIGNATURE",
        message: "Example webhook signature mismatch.",
      };
    }

    return { ok: true, provider: PROVIDER, timestamp };
  },
};
```

> Omit the timestamp checks if the provider does not sign a request timestamp (see `src/providers/github.ts` or `src/providers/shopify.ts` for reference).

### Step 2: Register and Export the Adapter

1. In `src/providers/index.ts`:
   - Import `exampleProvider` from `./example.js`.
   - Add `"example"` to the `BuiltInProvider` union type.
   - Add `[exampleProvider.name, exampleProvider]` to `getRegistry()`.
   - Re-export `exampleProvider`.
2. In `src/index.ts`:
   - Import and re-export `exampleProvider` alongside the other named providers.
3. Add a row for the new provider to the Supported Providers table in `README.md`.

### Step 3: Write Unit Tests in `tests/providers/<name>.test.ts`

Every provider test suite must cover:

- Valid signatures for `string` and `Uint8Array` (and `ArrayBuffer`) payloads
- Tampered payload, wrong secret, and empty/invalid secret
- Missing header(s) and malformed header format
- Expired and future timestamps plus `toleranceSeconds: 0` (for timestamped providers)
- Case-insensitive headers using both Fetch `Headers` instances and plain objects

```ts
import { describe, expect, it } from "vitest";
import { hmacSign } from "../../src/core/crypto.js";
import { bytesToHex, concatBytes, toBytes } from "../../src/core/encoding.js";
import { exampleProvider, verifyWebhook } from "../../src/index.js";

describe("example provider", () => {
  const SECRET = "example_secret_123";
  const NOW = 1_700_000_000;
  const PAYLOAD = '{"event":"created"}';

  async function sign(
    payload: string | Uint8Array | ArrayBuffer,
    secret: string,
    timestamp: number,
  ): Promise<string> {
    const signed = concatBytes(toBytes(`${timestamp}.`), toBytes(payload));
    return bytesToHex(await hmacSign("SHA-256", secret, signed));
  }

  it("verifies valid string and Uint8Array payloads", async () => {
    const sig = await sign(PAYLOAD, SECRET, NOW);
    const headers = {
      "x-example-signature": sig,
      "x-example-timestamp": String(NOW),
    };

    expect(
      await verifyWebhook("example", {
        payload: PAYLOAD,
        headers,
        secret: SECRET,
        now: NOW,
      }),
    ).toEqual({ ok: true, provider: "example", timestamp: NOW });

    expect(
      await exampleProvider.verify({
        payload: toBytes(PAYLOAD),
        headers: new Headers(headers),
        secret: SECRET,
        now: NOW,
      }),
    ).toEqual({ ok: true, provider: "example", timestamp: NOW });
  });

  it("rejects tampered payloads, wrong secrets, missing headers, and replay attacks", async () => {
    const sig = await sign(PAYLOAD, SECRET, NOW);
    const headers = {
      "x-example-signature": sig,
      "x-example-timestamp": String(NOW),
    };

    const tampered = await verifyWebhook("example", {
      payload: '{"event":"tampered"}',
      headers,
      secret: SECRET,
      now: NOW,
    });
    expect(tampered.ok).toBe(false);
    if (!tampered.ok) expect(tampered.reason).toBe("INVALID_SIGNATURE");

    const missing = await verifyWebhook("example", {
      payload: PAYLOAD,
      headers: {},
      secret: SECRET,
      now: NOW,
    });
    expect(missing.ok).toBe(false);
    if (!missing.ok) expect(missing.reason).toBe("MISSING_HEADER");

    const expiredTs = NOW - 301;
    const expiredSig = await sign(PAYLOAD, SECRET, expiredTs);
    const expired = await verifyWebhook("example", {
      payload: PAYLOAD,
      headers: {
        "x-example-signature": expiredSig,
        "x-example-timestamp": String(expiredTs),
      },
      secret: SECRET,
      now: NOW,
    });
    expect(expired.ok).toBe(false);
    if (!expired.ok) expect(expired.reason).toBe("EXPIRED_TIMESTAMP");
  });
});
```

### Step 4: Run Quality Gates & Open a PR

```bash
npm install
npm run check
```

`npm run check` runs TypeScript typechecking (`tsc --noEmit`), the full Vitest suite (`vitest run`), and the dual ESM/CJS/DTS build (`tsup`). Once everything passes, open a Pull Request and include a link to the provider's official webhook verification documentation.
