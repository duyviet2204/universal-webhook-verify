import { verifyHmacHex } from "../core/crypto.js";
import { concatBytes, toBytes } from "../core/encoding.js";
import { getHeader } from "../core/headers.js";
import { parseTimestamp, validateTimestamp } from "../core/timestamp.js";
import type { ProviderAdapter, VerifyOptions, VerifyResult } from "../core/types.js";

const PROVIDER = "slack";
const SIGNATURE_HEADER = "x-slack-signature";
const TIMESTAMP_HEADER = "x-slack-request-timestamp";
const SIGNATURE_PREFIX = "v0=";

/**
 * Slack webhook signature verifier (`x-slack-signature`, `x-slack-request-timestamp`, HMAC-SHA256 hex).
 */
export const slackProvider: ProviderAdapter = {
  name: PROVIDER,

  async verify(options: VerifyOptions): Promise<VerifyResult> {
    if (options.secret.length === 0) {
      return { ok: false, provider: PROVIDER, reason: "INVALID_SECRET", message: "Slack signing secret must not be empty." };
    }

    const signatureHeader = getHeader(options.headers, SIGNATURE_HEADER);
    if (!signatureHeader) {
      return { ok: false, provider: PROVIDER, reason: "MISSING_HEADER", message: `Missing "${SIGNATURE_HEADER}" header.` };
    }

    const timestampHeader = getHeader(options.headers, TIMESTAMP_HEADER);
    if (!timestampHeader) {
      return { ok: false, provider: PROVIDER, reason: "MISSING_HEADER", message: `Missing "${TIMESTAMP_HEADER}" header.` };
    }

    if (!signatureHeader.startsWith(SIGNATURE_PREFIX) || signatureHeader.length === SIGNATURE_PREFIX.length) {
      return {
        ok: false,
        provider: PROVIDER,
        reason: "INVALID_HEADER_FORMAT",
        message: `Header "${SIGNATURE_HEADER}" must use the "${SIGNATURE_PREFIX}<hex>" format.`,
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

    const tsResult = validateTimestamp(timestamp, options.toleranceSeconds, options.now);
    if (!tsResult.ok) {
      return { ok: false, provider: PROVIDER, reason: tsResult.reason, message: tsResult.message };
    }

    const signedPayload = concatBytes(toBytes(`v0:${timestampHeader}:`), toBytes(options.payload));
    const signatureHex = signatureHeader.slice(SIGNATURE_PREFIX.length);
    const valid = await verifyHmacHex("SHA-256", options.secret, signedPayload, signatureHex);

    if (!valid) {
      return { ok: false, provider: PROVIDER, reason: "INVALID_SIGNATURE", message: "Slack webhook signature mismatch." };
    }

    return { ok: true, provider: PROVIDER, timestamp };
  },
};
