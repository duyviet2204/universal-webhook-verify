import { verifyHmacHex } from "../core/crypto.js";
import { toBytes } from "../core/encoding.js";
import { getHeader } from "../core/headers.js";
import type { ProviderAdapter, VerifyOptions, VerifyResult } from "../core/types.js";

const PROVIDER = "github";
const SIGNATURE_HEADER = "x-hub-signature-256";
const SIGNATURE_PREFIX = "sha256=";

/**
 * GitHub webhook signature verifier (`x-hub-signature-256`, HMAC-SHA256 hex).
 */
export const githubProvider: ProviderAdapter = {
  name: PROVIDER,

  async verify(options: VerifyOptions): Promise<VerifyResult> {
    if (options.secret.length === 0) {
      return {
        ok: false,
        provider: PROVIDER,
        reason: "INVALID_SECRET",
        message: "GitHub webhook secret must not be empty.",
      };
    }

    const header = getHeader(options.headers, SIGNATURE_HEADER);
    if (!header) {
      return {
        ok: false,
        provider: PROVIDER,
        reason: "MISSING_HEADER",
        message: `Missing "${SIGNATURE_HEADER}" header.`,
      };
    }

    if (!header.startsWith(SIGNATURE_PREFIX) || header.length === SIGNATURE_PREFIX.length) {
      return {
        ok: false,
        provider: PROVIDER,
        reason: "INVALID_HEADER_FORMAT",
        message: `Header "${SIGNATURE_HEADER}" must use the "${SIGNATURE_PREFIX}<hex>" format.`,
      };
    }

    const signatureHex = header.slice(SIGNATURE_PREFIX.length);
    const valid = await verifyHmacHex(
      "SHA-256",
      options.secret,
      toBytes(options.payload),
      signatureHex,
    );

    if (!valid) {
      return {
        ok: false,
        provider: PROVIDER,
        reason: "INVALID_SIGNATURE",
        message: "GitHub webhook signature mismatch.",
      };
    }

    return { ok: true, provider: PROVIDER };
  },
};
