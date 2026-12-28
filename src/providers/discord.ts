import { verifyEd25519 } from "../core/crypto.js";
import { concatBytes, hexToBytes, toBytes } from "../core/encoding.js";
import { getHeader } from "../core/headers.js";
import { parseTimestamp, validateTimestamp } from "../core/timestamp.js";
import type { ProviderAdapter, VerifyOptions, VerifyResult } from "../core/types.js";

const PROVIDER = "discord";
const SIGNATURE_HEADER = "x-signature-ed25519";
const TIMESTAMP_HEADER = "x-signature-timestamp";
const PUBLIC_KEY_BYTES = 32;
const SIGNATURE_BYTES = 64;

/**
 * Discord interaction webhook verifier (`x-signature-ed25519`, `x-signature-timestamp`, Ed25519).
 */
export const discordProvider: ProviderAdapter = {
  name: PROVIDER,

  async verify(options: VerifyOptions): Promise<VerifyResult> {
    const publicKeyBytes = hexToBytes(options.secret);
    if (publicKeyBytes === null || publicKeyBytes.byteLength !== PUBLIC_KEY_BYTES) {
      return {
        ok: false,
        provider: PROVIDER,
        reason: "INVALID_SECRET",
        message: "Discord public key must be a 32-byte (64-character) hex string.",
      };
    }

    const signatureHeader = getHeader(options.headers, SIGNATURE_HEADER);
    if (!signatureHeader) {
      return { ok: false, provider: PROVIDER, reason: "MISSING_HEADER", message: `Missing "${SIGNATURE_HEADER}" header.` };
    }

    const timestampHeader = getHeader(options.headers, TIMESTAMP_HEADER);
    if (!timestampHeader) {
      return { ok: false, provider: PROVIDER, reason: "MISSING_HEADER", message: `Missing "${TIMESTAMP_HEADER}" header.` };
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

    const signatureBytes = hexToBytes(signatureHeader);
    if (signatureBytes === null || signatureBytes.byteLength !== SIGNATURE_BYTES) {
      return {
        ok: false,
        provider: PROVIDER,
        reason: "INVALID_HEADER_FORMAT",
        message: `Header "${SIGNATURE_HEADER}" must be a 64-byte (128-character) hex string.`,
      };
    }

    const tsResult = validateTimestamp(timestamp, options.toleranceSeconds, options.now);
    if (!tsResult.ok) {
      return { ok: false, provider: PROVIDER, reason: tsResult.reason, message: tsResult.message };
    }

    const signedPayload = concatBytes(toBytes(timestampHeader), toBytes(options.payload));
    const valid = await verifyEd25519(options.secret, signedPayload, signatureHeader);

    if (!valid) {
      return { ok: false, provider: PROVIDER, reason: "INVALID_SIGNATURE", message: "Discord webhook signature mismatch." };
    }

    return { ok: true, provider: PROVIDER, timestamp };
  },
};
