import { verifyHmacBase64 } from "../core/crypto.js";
import { base64ToBytes, toBytes } from "../core/encoding.js";
import { getHeader } from "../core/headers.js";
import type { ProviderAdapter, VerifyOptions, VerifyResult } from "../core/types.js";

const PROVIDER = "shopify";
const SIGNATURE_HEADER = "x-shopify-hmac-sha256";

/**
 * Shopify webhook signature verifier (`x-shopify-hmac-sha256`, HMAC-SHA256 Base64).
 */
export const shopifyProvider: ProviderAdapter = {
  name: PROVIDER,

  async verify(options: VerifyOptions): Promise<VerifyResult> {
    if (options.secret.length === 0) {
      return {
        ok: false,
        provider: PROVIDER,
        reason: "INVALID_SECRET",
        message: "Shopify webhook secret must not be empty.",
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

    if (base64ToBytes(signatureHeader) === null) {
      return {
        ok: false,
        provider: PROVIDER,
        reason: "INVALID_HEADER_FORMAT",
        message: `Header "${SIGNATURE_HEADER}" must be valid Base64.`,
      };
    }

    const valid = await verifyHmacBase64(
      "SHA-256",
      options.secret,
      toBytes(options.payload),
      signatureHeader,
    );

    if (!valid) {
      return {
        ok: false,
        provider: PROVIDER,
        reason: "INVALID_SIGNATURE",
        message: "Shopify webhook signature mismatch.",
      };
    }

    return { ok: true, provider: PROVIDER };
  },
};
