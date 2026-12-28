# universal-webhook-verify

[![CI](https://github.com/duyviet2204/universal-webhook-verify/actions/workflows/ci.yml/badge.svg)](https://github.com/duyviet2204/universal-webhook-verify/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](./package.json)

**Zero-dependency, cross-runtime TypeScript library to verify webhook signatures and prevent replay attacks using a unified API and plugin-style provider adapters.**

Built exclusively on standard Web APIs (`crypto.subtle`, `TextEncoder`, `Headers`, `Uint8Array`)—works identically across **Node.js 20+**, **Cloudflare Workers**, **Deno**, **Bun**, and **Vercel Edge**.

## Why?

- **Zero runtime dependencies** — No `node:crypto`, no `Buffer`, no transitive bloat.
- **Security by default** — Verifies against raw payload bytes (`string | Uint8Array | ArrayBuffer`), uses constant-time digest comparison, and enforces timestamp replay windows (`300s` default).
- **Never throws on invalid webhooks** — Returns a typed discriminated union (`VerifyResult`) with machine-readable failure reasons.
- **Tree-shakable & extensible** — Import only the adapter you need, or plug in custom providers at runtime with `registerProvider()`.

## Runtime Support

| Runtime | Support | Notes |
| --- | --- | --- |
| **Node.js** | `>= 20.0.0` | Native Web Crypto HMAC & Ed25519 |
| **Cloudflare Workers** | Supported | Native `crypto.subtle` & `Headers` |
| **Deno** | Supported | Standard Web APIs |
| **Bun** | Supported | Standard Web APIs |
| **Vercel Edge / Browsers** | Supported | Any runtime with Web Crypto API |

## Installation

```bash
npm install universal-webhook-verify
```

## Quickstart

```ts
import { verifyWebhook } from "universal-webhook-verify";

const result = await verifyWebhook("stripe", {
  payload: rawBody, // string | Uint8Array | ArrayBuffer (never parsed JSON)
  headers: req.headers, // Web Headers or plain Record<string, string | string[] | undefined>
  secret: process.env.STRIPE_WEBHOOK_SECRET!,
});

if (!result.ok) {
  console.error(result.reason, result.message);
}
```

## Supported Providers

| Provider | Identifier | Header(s) | Algorithm | Replay Protection |
| --- | --- | --- | --- | --- |
| **Stripe** | `"stripe"` | `stripe-signature` | HMAC-SHA256 (hex, multi-`v1` rotation) | Yes (`300s` default) |
| **GitHub** | `"github"` | `x-hub-signature-256` | HMAC-SHA256 (hex) | No |
| **Slack** | `"slack"` | `x-slack-signature`, `x-slack-request-timestamp` | HMAC-SHA256 (hex) | Yes (`300s` default) |
| **Shopify** | `"shopify"` | `x-shopify-hmac-sha256` | HMAC-SHA256 (Base64) | No |
| **Discord** | `"discord"` | `x-signature-ed25519`, `x-signature-timestamp` | Ed25519 (hex) | Yes (`300s` default) |

## Framework Examples

### Express (Node.js)

Always capture the **raw body** with `express.raw()`—never pass `JSON.stringify(req.body)` after `express.json()`.

```ts
import express from "express";
import { verifyWebhook } from "universal-webhook-verify";

const app = express();

app.post(
  "/webhooks/stripe",
  express.raw({ type: "application/json" }),
  async (req, res) => {
    const result = await verifyWebhook("stripe", {
      payload: req.body as Uint8Array,
      headers: req.headers,
      secret: process.env.STRIPE_WEBHOOK_SECRET ?? "",
    });

    if (!result.ok) {
      return res.status(401).json({ error: result.reason, message: result.message });
    }

    const event = JSON.parse(new TextDecoder().decode(req.body as Uint8Array));
    // Handle verified event...
    return res.status(200).json({ received: true, id: event.id });
  },
);
```

### Cloudflare Workers

```ts
import { verifyWebhook } from "universal-webhook-verify";

interface Env {
  GITHUB_WEBHOOK_SECRET: string;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const rawBody = await request.arrayBuffer();

    const result = await verifyWebhook("github", {
      payload: rawBody,
      headers: request.headers,
      secret: env.GITHUB_WEBHOOK_SECRET,
    });

    if (!result.ok) {
      return new Response(`${result.reason}: ${result.message}`, { status: 401 });
    }

    return new Response("OK", { status: 200 });
  },
};
```

### Direct Adapter Imports (Tree-Shaking)

To bundle only a single provider without the registry:

```ts
import { stripeProvider } from "universal-webhook-verify";

const result = await stripeProvider.verify({
  payload: rawBody,
  headers: request.headers,
  secret: process.env.STRIPE_WEBHOOK_SECRET ?? "",
});
```

### Custom Providers

Register any custom provider at runtime with `registerProvider`:

```ts
import {
  registerProvider,
  verifyWebhook,
  type ProviderAdapter,
} from "universal-webhook-verify";

const myProvider: ProviderAdapter = {
  name: "acme",
  async verify(options) {
    // Verify options.payload and options.headers using Web Crypto...
    return { ok: true, provider: "acme" };
  },
};

registerProvider(myProvider);

const result = await verifyWebhook("acme", {
  payload: rawBody,
  headers: request.headers,
  secret: "my_secret",
});
```

## API Reference

### `verifyWebhook(provider, options)`

- `provider`: `"stripe" | "github" | "slack" | "shopify" | "discord"` or any custom registered name (case-insensitive).
- `options: VerifyOptions`:
  - `payload: string | Uint8Array | ArrayBuffer` — Raw request body.
  - `headers: Headers | Record<string, string | string[] | undefined>` — Request headers (looked up case-insensitively).
  - `secret: string` — Provider signing secret (or 32-byte hex public key for Discord).
  - `toleranceSeconds?: number` — Replay tolerance window in seconds for timestamped providers (default: `300`, set `0` to disable).
  - `now?: number` — Optional current Unix timestamp in seconds for deterministic testing.
- Returns `Promise<VerifyResult>`:
  - Success: `{ ok: true; provider: string; timestamp?: number }`
  - Failure: `{ ok: false; provider: string; reason: VerifyFailureReason; message: string }`

### Failure Reasons (`VerifyFailureReason`)

- `"UNKNOWN_PROVIDER"` — Provider name is not built-in or registered.
- `"MISSING_HEADER"` — One or more required signature/timestamp headers are absent.
- `"INVALID_HEADER_FORMAT"` — Header syntax, prefix, encoding, or timestamp format is invalid.
- `"EXPIRED_TIMESTAMP"` — Timestamp is older than `now - toleranceSeconds`.
- `"FUTURE_TIMESTAMP"` — Timestamp is further ahead than `now + toleranceSeconds`.
- `"INVALID_SIGNATURE"` — Cryptographic signature did not match the payload and secret.
- `"INVALID_SECRET"` — Secret is empty or malformed (e.g., invalid 32-byte hex Discord public key).

## Add a Provider in 15 Minutes

Want support for Twilio, Linear, Paddle, Clerk, Resend, or another webhook provider? Every built-in adapter is a self-contained ~50-line file using our shared Web Crypto primitives.

- Read **[CONTRIBUTING.md](./CONTRIBUTING.md)** for the 4-step guide and copy-paste templates.
- Or [request / claim a new provider](https://github.com/duyviet2204/universal-webhook-verify/issues/new?template=new-provider.yml) via GitHub Issues.

## License

[MIT](./LICENSE) © 2026 duyviet2204
