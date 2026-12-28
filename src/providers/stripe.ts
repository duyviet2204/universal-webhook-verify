import { hmacSign, timingSafeEqual } from "../core/crypto.js";
import { concatBytes, hexToBytes, toBytes } from "../core/encoding.js";
import { getHeader } from "../core/headers.js";
import { parseTimestamp, validateTimestamp } from "../core/timestamp.js";
import type { ProviderAdapter, VerifyOptions, VerifyResult } from "../core/types.js";

const PROVIDER = "stripe";
const SIGNATURE_HEADER = "stripe-signature";

function parseStripeSignatureHeader(header: string): {
  timestampRaw: string;
  signatures: string[];
} | null {
  let timestampRaw: string | undefined;
  const signatures: string[] = [];

  for (const segment of header.split(",")) {
    const trimmed = segment.trim();
    if (trimmed.length === 0) continue;
    const eqIndex = trimmed.indexOf("=");
    if (eqIndex <= 0) return null;

    const key = trimmed.slice(0, eqIndex).trim();
    const value = trimmed.slice(eqIndex + 1).trim();
    if (key === "t") {
      if (timestampRaw !== undefined || value.length === 0) return null;
      timestampRaw = value;
    } else if (key === "v1" && value.length > 0) {
      signatures.push(value);
    }
  }

  if (timestampRaw === undefined || signatures.length === 0) return null;
  return { timestampRaw, signatures };
}

/**
 * Stripe webhook signature verifier (`stripe-signature`, HMAC-SHA256, multi-`v1` key rotation).
 */
export const stripeProvider: ProviderAdapter = {
  name: PROVIDER,

  async verify(options: VerifyOptions): Promise<VerifyResult> {
    if (options.secret.length === 0) {
      return { ok: false, provider: PROVIDER, reason: "INVALID_SECRET", message: "Stripe webhook secret must not be empty." };
    }

    const header = getHeader(options.headers, SIGNATURE_HEADER);
    if (!header) {
      return { ok: false, provider: PROVIDER, reason: "MISSING_HEADER", message: `Missing "${SIGNATURE_HEADER}" header.` };
    }

    const parsed = parseStripeSignatureHeader(header);
    const timestamp = parsed ? parseTimestamp(parsed.timestampRaw) : null;
    if (!parsed || timestamp === null) {
      return { ok: false, provider: PROVIDER, reason: "INVALID_HEADER_FORMAT", message: `Malformed "${SIGNATURE_HEADER}" header.` };
    }

    const tsResult = validateTimestamp(timestamp, options.toleranceSeconds, options.now);
    if (!tsResult.ok) {
      return { ok: false, provider: PROVIDER, reason: tsResult.reason, message: tsResult.message };
    }

    const signedPayload = concatBytes(toBytes(`${parsed.timestampRaw}.`), toBytes(options.payload));
    const expectedDigest = await hmacSign("SHA-256", options.secret, signedPayload);

    let matched = false;
    for (const sigHex of parsed.signatures) {
      const candidate = hexToBytes(sigHex);
      if (candidate !== null && timingSafeEqual(expectedDigest, candidate)) {
        matched = true;
      }
    }

    if (!matched) {
      return { ok: false, provider: PROVIDER, reason: "INVALID_SIGNATURE", message: "Stripe webhook signature mismatch." };
    }

    return { ok: true, provider: PROVIDER, timestamp };
  },
};
